/*
 * T184 Log & Support-Bundle Redactor (absorbs T219 Log Leak Scan) — @bespoke-standalone-v3.5
 * Zero dependencies, zero external imports, zero network calls.
 * UMD: CommonJS in Node 20+, window.Tool in strict-CSP browsers.
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  else root.Tool = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const TOOL_META = {
    id: 'T184',
    slug: 'log-redactor',
    title: 'Log & Support-Bundle Redactor',
    version: '3.5.0',
    acceptedExtensions: ['.log', '.jsonl', '.har', '.env', '.txt', '.zip'],
  };

  const MAX_INPUT_CHARS = 5 * 1024 * 1024;
  const MAX_ZIP_ENTRIES = 128;
  const MAX_INFLATED_BYTES = 10 * 1024 * 1024;
  const MAX_TOTAL_INFLATED_BYTES = 25 * 1024 * 1024;
  const MAX_FINDINGS = 250;

  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3 };

  const DEMO_JWT =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
    'eyJzdWIiOiJ1c3JfODQyMSIsImVtYWlsIjoiZWxlbmEudmFuY2VAYWNtZS5leGFtcGxlIiwicm9sZSI6ImJpbGxpbmdfYWRtaW4ifQ.' +
    'SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c';

  const PRESET_PROD_INCIDENT_LOG = [
    '2026-11-12T08:14:01.102Z INFO  gateway req_id=req_9f41a client_ip=203.0.113.42 method=POST path=/v1/checkout/charge tracking_id=9841029384756123',
    '2026-11-12T08:14:01.118Z DEBUG auth    req_id=req_9f41a Authorization: Bearer ' + DEMO_JWT,
    '2026-11-12T08:14:01.124Z DEBUG auth    req_id=req_9f41a Cookie: session=sess_prod_8a91c2f7d4e6b012; csrf=csrf_tok_9918ab32cd; theme=dark',
    '2026-11-12T08:14:01.209Z INFO  billing req_id=req_9f41a customer=elena.vance@acme.example phone=+1-415-555-0192 card=4532-0151-1283-0366 ssn=482-73-9104',
    '2026-11-12T08:14:01.340Z WARN  stripe  req_id=req_9f41a retrying gateway with key=sk_test_demoStripeKey9988776655443322 aws_key=AKIAIOSFODNN7EXAMPLE',
    '2026-11-12T08:14:01.412Z ERROR db-pool req_id=req_9f41a dial failed dsn=postgres://checkout_svc:Pr0dDbPass!2026@10.42.8.19:5432/payments?sslmode=require',
    '2026-11-12T08:14:01.588Z WARN  llm-ops req_id=req_9f41a fallback summary client_ip=203.0.113.42 openai_key=sk-proj-demoLogKey00112233445566778899AABB',
    '2026-11-12T08:14:01.701Z ERROR ci-hook req_id=req_9f41a alert dispatch failed github_pat=ghp_demoLogToken1234567890abcdef123456 password=FallbackRelay!9821',
    '2026-11-12T08:14:01.845Z ERROR gateway req_id=req_9f41a status=503 client_ip=203.0.113.42 customer=elena.vance@acme.example jwt=' + DEMO_JWT,
  ].join('\n');

  const PRESET_CLEAN_LOG = [
    '2026-11-12T09:00:01.004Z INFO  gateway req_id=req_a102b bind=127.0.0.1 status=200 latency_ms=14 route=/healthz',
    '2026-11-12T09:00:02.118Z INFO  worker  req_id=req_a102c queue=invoice-pdf depth=3 tracking_id=9841029384756123',
    '2026-11-12T09:00:03.402Z WARN  cache   req_id=req_a102d redis_pool=primary miss_ratio=0.12 fallback=read-replica',
    '2026-11-12T09:00:04.519Z INFO  billing req_id=req_a102e tenant_hash=sha256_7f2b91c0 status=201 duration_ms=42',
    '2026-11-12T09:00:05.900Z INFO  metrics exporter=prometheus bind=0.0.0.0 scrape_ok=true active_conns=18',
  ].join('\n');

  const PRESET_CHROME_HAR = JSON.stringify(
    {
      log: {
        version: '1.2',
        creator: { name: 'Chrome DevTools', version: '131.0' },
        entries: [
          {
            startedDateTime: '2026-11-12T08:22:10.410Z',
            time: 184,
            serverIPAddress: '198.51.100.24',
            request: {
              method: 'POST',
              url: 'https://api.acme.example/v2/sessions/refresh?access_token=tok_query_live_982173645&org=acme',
              httpVersion: 'HTTP/2.0',
              headers: [
                { name: 'Authorization', value: 'Bearer ' + DEMO_JWT },
                { name: 'Cookie', value: 'session=sess_har_55f19a8bc712; sid=sid_har_00991122aabb; locale=en-US' },
                { name: 'X-Api-Key', value: 'sk-proj-demoLogKey00112233445566778899AABB' },
                { name: 'X-Forwarded-For', value: '203.0.113.42' },
              ],
              queryString: [
                { name: 'access_token', value: 'tok_query_live_982173645' },
                { name: 'org', value: 'acme' },
              ],
              cookies: [
                { name: 'session', value: 'sess_har_55f19a8bc712' },
                { name: 'sid', value: 'sid_har_00991122aabb' },
              ],
              postData: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  email: 'elena.vance@acme.example',
                  password: 'UserPass!8812',
                  cardNumber: '4532-0151-1283-0366',
                }),
              },
            },
            response: {
              status: 200,
              statusText: 'OK',
              headers: [
                { name: 'Content-Type', value: 'application/json' },
                { name: 'Set-Cookie', value: 'session=sess_har_55f19a8bc712; Path=/; HttpOnly; Secure; SameSite=Lax' },
              ],
              cookies: [
                { name: 'session', value: 'sess_har_55f19a8bc712', httpOnly: true, secure: true },
              ],
              content: {
                mimeType: 'application/json',
                text: JSON.stringify({
                  ok: true,
                  user: 'elena.vance@acme.example',
                  token: DEMO_JWT,
                  clientIp: '203.0.113.42',
                }),
              },
            },
          },
        ],
      },
    },
    null,
    2,
  );

  const PRESET_JSONL_PEM_DB = [
    JSON.stringify({
      ts: '2026-11-12T08:30:00.011Z',
      level: 'info',
      svc: 'ingest-api',
      client_ip: '2001:db8:85a3::8a2e:370:7334',
      actor: 'ops.oncall@acme.example',
      slack_token: ['xoxb', '123456789012', '1234567890123', 'demoSlackTokenABCDEF'].join('-'),
      hf_token: 'hf_demoHuggingFaceToken1234567890abcdef',
    }),
    JSON.stringify({
      ts: '2026-11-12T08:30:01.204Z',
      level: 'error',
      svc: 'db-migrator',
      dsn: 'mongodb+srv://migrator:M1grate$ecret99@cluster0.internal.example/prod_ledger',
      google_key: 'AIzaSyDemoKeyExample1234567890abcdefghi',
      gitlab_pat: 'glpat-demoGitLabToken12345678',
      actor: 'ops.oncall@acme.example',
    }),
    JSON.stringify({
      ts: '2026-11-12T08:30:02.450Z',
      level: 'error',
      svc: 'tls-reloader',
      client_ip: '2001:db8:85a3::8a2e:370:7334',
      msg: 'failed parsing inline signing key',
      privateKey: '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQDemoKeyBlock01\nK9aBcDeFgHiJkLmNoPqRsTuVwXyZ0123456789DemoKeyBlock02\n-----END PRIVATE KEY-----',
    }),
    '-----BEGIN RSA PRIVATE KEY-----',
    'MIIEowIBAAKCAQEAtDemoRawMultilinePemPayloadLineOne11223344556677',
    '8899AABBCCDDEEFFDemoRawMultilinePemPayloadLineTwo99887766554433',
    '-----END RSA PRIVATE KEY-----',
  ].join('\n');

  const SPEC = {
    id: 'T184',
    slug: 'log-redactor',
    name: 'Log Redactor',
    displayTitle: 'Log & Support-Bundle Redactor',
    category: 'observability',
    categoryLabel: 'Logs & reliability',
    accent: '#f59e0b',
    tier: 'major',
    score: 96,
    problem: 'Incident logs, structured JSONL streams, Chrome .har captures, and .zip support bundles routinely leak API keys, JWTs, cookies, PEM keys, DB URIs, payment cards, emails, and client IPs into LLMs and issue trackers.',
    solution: 'Deterministically scrubs secrets and PII offline under strict CSP with format-preserving pseudonymization (<JWT_01>, <IPV4_01>, <AWS_KEY_01>) that preserves cross-line and cross-file debugging correlation plus RAM-only local re-hydration.',
    gap: 'Engineers cannot upload raw incident logs or HAR/ZIP bundles to cloud redactors, and naive [REDACTED] stripping destroys correlation needed to debug outages.',
    mode: 'text',
    modeLabel: 'Air-Gapped Log & Support-Bundle Redactor',
    schemaLabel: 'Incident .log / .jsonl / .har / .env / .zip support bundle',
    workflow: [
      'Drop or paste a raw .log, .jsonl, .env, Chrome .har capture, or multi-file .zip support bundle locally under CSP default-src \'none\'.',
      'Scrub cloud/API keys, JWTs, Bearer/Cookie sessions, PEM blocks, DB URIs, Luhn-verified cards, SSNs, emails, phones, IPs, and secret key-value pairs into correlated placeholders.',
      'Copy or download the LLM-safe scrubbed output (or valid scrubbed .har JSON), inspect the Pseudonym Correlation Ledger, and export OASIS SARIF 2.1.0 or PR Markdown.',
      'Optionally paste an LLM reply into the RAM-only Local Re-Hydration Drawer to restore original values on your own machine without secrets ever leaving the browser.',
    ],
    presets: [
      {
        id: 'prod-checkout-incident',
        label: 'Production Checkout Incident .log',
        filename: 'checkout-incident.log',
        input: PRESET_PROD_INCIDENT_LOG,
      },
      {
        id: 'clean-sanitized-log',
        label: 'Clean Sanitized Log (Ready)',
        filename: 'sanitized-gateway.log',
        input: PRESET_CLEAN_LOG,
      },
      {
        id: 'chrome-har-capture',
        label: 'Chrome .har Capture with Cookies & JWT',
        filename: 'checkout-session.har',
        input: PRESET_CHROME_HAR,
      },
      {
        id: 'structured-jsonl-pem-db',
        label: 'Structured App .jsonl + PEM & DB URI',
        filename: 'app-events.jsonl',
        input: PRESET_JSONL_PEM_DB,
      },
    ],
    sample: PRESET_PROD_INCIDENT_LOG,
    case: {
      id: 'CASE-T184',
      name: 'Log Redactor',
      failure: 'Incident logs, HAR traces, and support bundles ship raw secrets, session cookies, credentials, and PII into third-party AI assistants and issue trackers.',
      objective: 'Deterministically redact secrets and PII offline using format-preserving correlation placeholders across logs, HAR captures, and ZIP bundles under strict CSP.',
      gap: 'No zero-dependency local redactor preserves cross-file correlation across logs, HAR files, and ZIP support bundles with RAM-only re-hydration.',
      acceptance: [
        'All detected secrets and PII are replaced with deterministic correlated placeholders (e.g. <JWT_01>, <IPV4_01>, <AWS_KEY_01>) with zero plaintext leakage in scrubbed output, SARIF, or Markdown.',
        'Valid Chrome .har captures remain parseable JSON after scrubbing, and multi-file .zip support bundles correlate identical tokens across entries.',
        'Re-hydration stays strictly in-memory via dePseudonymize() and never leaves the local device or persists to storage.',
      ],
    },
    version: TOOL_META.version,
  };

  /* ---------- Utilities ---------- */
  function fail(message) {
    throw new Error(message);
  }

  function nowMs() {
    return typeof performance !== 'undefined' && typeof performance.now === 'function'
      ? performance.now()
      : Date.now();
  }

  function clip(value, max) {
    const str = String(value == null ? '' : value);
    return str.length > max ? str.slice(0, max - 1) + '…' : str;
  }

  function isValidLuhn(rawDigits) {
    const digits = String(rawDigits || '').replace(/\D/g, '');
    if (digits.length < 13 || digits.length > 19) return false;
    if (/^0+$/.test(digits)) return false;
    let sum = 0;
    let shouldDouble = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let n = digits.charCodeAt(i) - 48;
      if (n < 0 || n > 9) return false;
      if (shouldDouble) {
        n *= 2;
        if (n > 9) n -= 9;
      }
      sum += n;
      shouldDouble = !shouldDouble;
    }
    return sum % 10 === 0;
  }

  function isValidSsn(ssn) {
    const m = /^(\d{3})-(\d{2})-(\d{4})$/.exec(ssn);
    if (!m) return false;
    const area = Number(m[1]);
    const group = Number(m[2]);
    const serial = Number(m[3]);
    if (area === 0 || area === 666 || area >= 900) return false;
    if (group === 0 || serial === 0) return false;
    return true;
  }

  function isValidIpv6(candidate) {
    if (!candidate || typeof candidate !== 'string') return false;
    if (candidate.indexOf(':') === -1) return false;
    // Reject simple timestamps like 08:14:01
    if (/^\d{1,2}:\d{2}:\d{2}$/.test(candidate)) return false;
    const doubleColonCount = (candidate.match(/::/g) || []).length;
    if (doubleColonCount > 1) return false;
    const parts = candidate.split(':');
    if (doubleColonCount === 0 && parts.length !== 8) return false;
    if (doubleColonCount === 1 && parts.length > 8) return false;
    let nonEmpty = 0;
    for (let i = 0; i < parts.length; i++) {
      const p = parts[i];
      if (p === '') continue;
      if (!/^[0-9a-fA-F]{1,4}$/.test(p)) return false;
      nonEmpty++;
    }
    if (doubleColonCount === 1 && nonEmpty === 0 && candidate !== '::') return false;
    return true;
  }

  function isLoopbackIp(val) {
    const lower = String(val || '').toLowerCase();
    return lower === '127.0.0.1' || lower === '0.0.0.0' || lower === '::1' || lower === '::';
  }

  function isAlreadyRedactedValue(val) {
    const s = String(val || '').trim();
    if (!s) return true;
    if (/^<[A-Z0-9_]+_\d{2,}>$/.test(s)) return true;
    if (/^\$\{env:[^}]+\}$/i.test(s)) return true;
    if (/^(?:\*{3,}|\[?REDACTED\]?|null|true|false|undefined|none|empty|changeme)$/i.test(s)) return true;
    return false;
  }

  function maskSecretPreview(raw, prefix) {
    const s = String(raw == null ? '' : raw);
    if (prefix === 'PEM_BLOCK') return '-----BEGIN…KEY-----';
    if (prefix === 'CARD') {
      const digits = s.replace(/\D/g, '');
      return digits.slice(0, 4) + '…' + digits.slice(-4);
    }
    if (prefix === 'EMAIL') {
      const at = s.indexOf('@');
      if (at > 1) {
        const domain = s.slice(at + 1);
        const dot = domain.lastIndexOf('.');
        const maskedDomain = dot > 1 ? domain.slice(0, 2) + '…' + domain.slice(dot) : '…';
        return s.slice(0, Math.min(2, at)) + '…@' + maskedDomain;
      }
    }
    if (prefix === 'DB_URI') {
      const schemeEnd = s.indexOf('://');
      if (schemeEnd > 0) {
        return s.slice(0, schemeEnd + 3) + '***:…@***';
      }
    }
    if (s.length <= 5) return s.slice(0, 1) + '…' + s.slice(-1);
    if (s.length <= 9) return s.slice(0, 2) + '…' + s.slice(-2);
    return s.slice(0, 4) + '…' + s.slice(-3);
  }

  function buildLineStarts(str) {
    const starts = [0];
    for (let i = 0; i < str.length; i++) {
      if (str.charCodeAt(i) === 10) starts.push(i + 1);
    }
    return starts;
  }

  function offsetToLine(lineStarts, offset) {
    let lo = 0;
    let hi = lineStarts.length - 1;
    while (lo <= hi) {
      const mid = (lo + hi) >> 1;
      if (lineStarts[mid] <= offset) lo = mid + 1;
      else hi = mid - 1;
    }
    return Math.max(1, hi + 1);
  }

  function findLineNumber(rawText, needle, fallbackLine, fromOffset) {
    if (!rawText || !needle) return fallbackLine || 1;
    const idx = rawText.indexOf(String(needle), fromOffset || 0);
    if (idx === -1) return fallbackLine || 1;
    let line = 1;
    for (let i = 0; i < idx; i++) {
      if (rawText.charCodeAt(i) === 10) line++;
    }
    return line;
  }

  /* ---------- Deterministic Correlation Session ---------- */
  function createRedactionSession(options) {
    const opts = options && typeof options === 'object' ? options : {};
    const scrubLoopback = Boolean(opts.scrubLoopback);
    const counters = Object.create(null);
    const valueToEntry = new Map();
    const reverseMap = Object.create(null);
    const ledger = [];
    const findings = [];

    function registerValue(rawValue, meta) {
      const key = String(rawValue);
      let entry = valueToEntry.get(key);
      if (!entry) {
        const nextNum = (counters[meta.prefix] || 0) + 1;
        counters[meta.prefix] = nextNum;
        const placeholder = '<' + meta.prefix + '_' + String(nextNum).padStart(2, '0') + '>';
        entry = {
          placeholder,
          prefix: meta.prefix,
          category: meta.category,
          ruleId: meta.ruleId,
          severity: meta.severity,
          hits: 0,
          maskedPreview: maskSecretPreview(key, meta.prefix),
          firstLine: meta.startLine || 1,
          firstUri: meta.uri || 'input.log',
        };
        valueToEntry.set(key, entry);
        reverseMap[placeholder] = key;
        ledger.push(entry);
      }
      entry.hits += 1;

      if (findings.length < MAX_FINDINGS) {
        findings.push({
          ruleId: meta.ruleId,
          severity: meta.severity,
          title: meta.category + ' leaked → ' + entry.placeholder,
          detail:
            'Detected ' + meta.category + ' (' + entry.maskedPreview + ') at ' +
            (meta.uri || 'input.log') + ':' + (meta.startLine || 1) +
            '. Replaced with deterministic placeholder ' + entry.placeholder +
            ' to preserve incident correlation without exposing raw data.',
          meta: (meta.uri || 'input.log') + ':' + (meta.startLine || 1) + ' · ' + entry.placeholder,
          uri: meta.uri || 'input.log',
          startLine: meta.startLine || 1,
          placeholder: entry.placeholder,
          category: meta.category,
          maskedPreview: entry.maskedPreview,
          hits: entry.hits,
          fixPatch: 'Replace ' + entry.maskedPreview + ' with ' + entry.placeholder + ' before sharing logs or pasting into AI tools.',
        });
      }
      return entry;
    }

    function syncFindingHitCounts() {
      const byPlaceholder = Object.create(null);
      for (let i = 0; i < ledger.length; i++) {
        byPlaceholder[ledger[i].placeholder] = ledger[i].hits;
      }
      for (let i = 0; i < findings.length; i++) {
        const f = findings[i];
        if (byPlaceholder[f.placeholder] != null) {
          f.hits = byPlaceholder[f.placeholder];
        }
      }
    }

    return {
      scrubLoopback,
      registerValue,
      syncFindingHitCounts,
      ledger,
      reverseMap,
      findings,
    };
  }

  /* ---------- Pattern Catalog & Span-Based Redaction ---------- */
  const CLOUD_KEY_PATTERNS = [
    { regex: /\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b/g, prefix: 'ANTHROPIC_KEY', category: 'Anthropic API Key' },
    { regex: /\bsk-proj-[A-Za-z0-9_-]{20,}\b/g, prefix: 'OPENAI_KEY', category: 'OpenAI Project API Key' },
    { regex: /\bsk-[A-Za-z0-9]{20,}\b/g, prefix: 'OPENAI_KEY', category: 'OpenAI API Key' },
    { regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, prefix: 'AWS_KEY', category: 'AWS Access Key ID' },
    { regex: /\b(?:ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{22,}|gho_[A-Za-z0-9]{20,}|ghu_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9]{20,})\b/g, prefix: 'GITHUB_PAT', category: 'GitHub Personal Access Token' },
    { regex: /\b(?:sk_live|rk_live|sk_test|rk_test)_[A-Za-z0-9]{16,}\b/g, prefix: 'STRIPE_KEY', category: 'Stripe Secret API Key' },
    { regex: /\bAIza[0-9A-Za-z_-]{30,}\b/g, prefix: 'GOOGLE_KEY', category: 'Google API Key' },
    { regex: /\bxox[baprs]-[0-9A-Za-z-]{10,}\b/g, prefix: 'SLACK_TOKEN', category: 'Slack Token' },
    { regex: /\bhf_[A-Za-z0-9]{20,}\b/g, prefix: 'HF_TOKEN', category: 'HuggingFace Access Token' },
    { regex: /\bglpat-[A-Za-z0-9_-]{18,}\b/g, prefix: 'GITLAB_PAT', category: 'GitLab Personal Access Token' },
    { regex: /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/g, prefix: 'API_KEY', category: 'SendGrid API Key' },
  ];

  const PEM_MULTILINE_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----/g;
  const PEM_ESCAPED_RE = /-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----(?:\\n|\\r\\n|[^"\\])*?-----END (?:RSA |EC |DSA |OPENSSH |ENCRYPTED |PGP )?PRIVATE KEY-----/g;
  const DB_URI_RE = /\b(?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver|clickhouse):\/\/[^\s"'<>]+:[^\s"'<>@]+@[^\s"'<>),;\]]+/gi;
  const JWT_RE = /\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b/g;
  const BEARER_RE = /(\b(?:Authorization\s*[:=]\s*["']?)?Bearer\s+)([A-Za-z0-9._~+/=-]{12,})/gi;
  const COOKIE_PAIR_RE = /(\b(?:session|sessionid|session_id|sid|connect\.sid|jsessionid|phpsessid|csrf|csrftoken|_csrf|xsrf-token|auth_token|refresh_token)=)([^;\s,"'&<>]{6,})/gi;
  const CARD_RE = /(?<![\dA-Za-z.])(?:\d{4}[-\s]\d{4}[-\s]\d{4}[-\s]\d{1,7}|\d{4}[-\s]\d{6}[-\s]\d{5}|\d{13,19})(?![\dA-Za-z.])/g;
  const SSN_RE = /(?<![\d-])(\d{3}-\d{2}-\d{4})(?![\d-])/g;
  const KV_QUOTED_RE = /(["']?(?:db_?pass(?:word)?|password|passwd|pwd|client_?secret|webhook_?secret|jwt_?secret|secret_?key|secret|access_?token|refresh_?token|id_?token|auth_?token|token|x_?api_?key|api_?key|private_?key|master_?key|encryption_?key)["']?\s*[:=]\s*)(["'])((?:(?!\2|\\).|\\.)+)\2/gi;
  const KV_UNQUOTED_RE = /(\b(?:db_?pass(?:word)?|password|passwd|pwd|client_?secret|webhook_?secret|jwt_?secret|secret_?key|secret|access_?token|refresh_?token|id_?token|auth_?token|token|x_?api_?key|api_?key|private_?key|master_?key|encryption_?key)\s*[:=]\s*)([^\s,;}\]"'&<>]{4,})/gi;
  const EMAIL_RE = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g;
  const PHONE_E164_RE = /(?<![\w+])(\+[1-9]\d{0,2}[-.\s]?(?:\(\d{2,4}\)|\d{2,4})[-.\s]?\d{3,4}[-.\s]?\d{3,4})\b/g;
  const PHONE_NA_RE = /(?<![\d.-])((?:\(\d{3}\)\s*|\b\d{3}[-.\s])\d{3}[-.\s]\d{4})\b/g;
  const IPV4_RE = /(?<![\d.vV])((?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(?:\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3})(?![\d.])/g;
  const IPV6_RE = /(?<![:\w])((?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}|(?:[0-9a-fA-F]{1,4}:){1,6}:[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4}){0,5}|(?:[0-9a-fA-F]{1,4}:){1,7}:|::(?:[0-9a-fA-F]{1,4}:){0,5}[0-9a-fA-F]{1,4})(?![:\w])/g;

  function collectTextSpans(rawText, options) {
    const scrubLoopback = Boolean(options && options.scrubLoopback);
    const spans = [];

    function addSpan(start, end, priority, ruleId, severity, prefix, category) {
      if (end <= start) return;
      const val = rawText.slice(start, end);
      if (isAlreadyRedactedValue(val)) return;
      spans.push({ start, end, priority, ruleId, severity, prefix, category, value: val });
    }

    function scanRegex(re, priority, ruleId, severity, prefix, category, valueExtractor, validator) {
      re.lastIndex = 0;
      let m;
      while ((m = re.exec(rawText)) !== null) {
        let matched;
        let start;
        if (typeof valueExtractor === 'function') {
          const res = valueExtractor(m);
          if (!res || !res.value) continue;
          matched = res.value;
          start = res.start;
        } else {
          matched = m[0];
          start = m.index;
        }
        if (!matched) continue;
        const end = start + matched.length;
        if (validator && !validator(matched, m, start, end)) continue;
        addSpan(start, end, priority, ruleId, severity, prefix, category);
      }
    }

    const afterGroup1 = (m) => ({ value: m[2], start: m.index + m[1].length });
    const afterGroup1And2 = (m) => ({ value: m[3], start: m.index + m[1].length + m[2].length });

    // Priority 1: PEM Private Keys (escaped JSON string & multiline raw)
    scanRegex(PEM_ESCAPED_RE, 1, 'LOG-RED-003', 'critical', 'PEM_BLOCK', 'PEM Private Key Block');
    scanRegex(PEM_MULTILINE_RE, 1, 'LOG-RED-003', 'critical', 'PEM_BLOCK', 'PEM Private Key Block');

    // Priority 2: Database Connection URIs with passwords
    scanRegex(DB_URI_RE, 2, 'LOG-RED-003', 'critical', 'DB_URI', 'Database Connection URI');

    // Priority 3: JWTs
    scanRegex(JWT_RE, 3, 'LOG-RED-002', 'critical', 'JWT', 'JSON Web Token (JWT)');

    // Priority 4: Cloud & API keys
    for (let i = 0; i < CLOUD_KEY_PATTERNS.length; i++) {
      const p = CLOUD_KEY_PATTERNS[i];
      scanRegex(p.regex, 4, 'LOG-RED-001', 'critical', p.prefix, p.category);
    }

    // Priority 5: Bearer tokens & Cookie/Session tokens
    scanRegex(BEARER_RE, 5, 'LOG-RED-002', 'critical', 'BEARER', 'Bearer Auth Token', afterGroup1, (val) => {
      return !isAlreadyRedactedValue(val) && val.length >= 12;
    });
    scanRegex(COOKIE_PAIR_RE, 5, 'LOG-RED-002', 'critical', 'SESSION', 'Session / CSRF Cookie Token', afterGroup1, (val) => {
      return !isAlreadyRedactedValue(val) && !/^(?:true|false|lax|strict|none|path|secure|httponly)$/i.test(val);
    });

    // Priority 6: Luhn-verified Payment Cards & SSNs
    scanRegex(CARD_RE, 6, 'LOG-RED-004', 'critical', 'CARD', 'Payment Card (Luhn-Verified)', null, (val) => {
      return isValidLuhn(val);
    });
    scanRegex(SSN_RE, 6, 'LOG-RED-004', 'critical', 'SSN', 'Social Security Number (SSN)', null, (val) => {
      return isValidSsn(val);
    });

    // Priority 7: Sensitive Key-Value leaks
    scanRegex(KV_QUOTED_RE, 7, 'LOG-RED-007', 'high', 'SECRET', 'Sensitive Key-Value Secret', afterGroup1And2, (val) => {
      return val.length >= 4 && !isAlreadyRedactedValue(val);
    });
    scanRegex(KV_UNQUOTED_RE, 7, 'LOG-RED-007', 'high', 'SECRET', 'Sensitive Key-Value Secret', afterGroup1, (val) => {
      if (val.length < 4 || isAlreadyRedactedValue(val)) return false;
      if (/^(?:https?:\/\/|\/[a-z])/i.test(val)) return false;
      return true;
    });

    // Priority 8: Email addresses & Phone numbers
    scanRegex(EMAIL_RE, 8, 'LOG-RED-005', 'high', 'EMAIL', 'Email Address');
    scanRegex(PHONE_E164_RE, 8, 'LOG-RED-005', 'high', 'PHONE', 'Phone Number', null, (val) => {
      const digits = val.replace(/\D/g, '');
      return digits.length >= 10 && digits.length <= 15;
    });
    scanRegex(PHONE_NA_RE, 8, 'LOG-RED-005', 'high', 'PHONE', 'Phone Number', null, (val) => {
      const digits = val.replace(/\D/g, '');
      if (digits.length !== 10) return false;
      // Exclude YYYY-MM-DD fragments or 000 area codes
      if (/^(?:19|20)\d{2}/.test(digits)) return false;
      if (digits.startsWith('000') || digits.startsWith('111')) return false;
      return true;
    });

    // Priority 9: IPv4 & IPv6 addresses
    scanRegex(IPV4_RE, 9, 'LOG-RED-006', 'medium', 'IPV4', 'IPv4 Address', null, (val) => {
      if (!scrubLoopback && isLoopbackIp(val)) return false;
      return true;
    });
    scanRegex(IPV6_RE, 9, 'LOG-RED-006', 'medium', 'IPV6', 'IPv6 Address', null, (val) => {
      if (!isValidIpv6(val)) return false;
      if (!scrubLoopback && isLoopbackIp(val)) return false;
      return true;
    });

    // Resolve overlaps deterministically: higher priority (lower number) first, then longer span, then earlier start
    spans.sort((a, b) => {
      if (a.priority !== b.priority) return a.priority - b.priority;
      const lenDiff = (b.end - b.start) - (a.end - a.start);
      if (lenDiff !== 0) return lenDiff;
      return a.start - b.start;
    });

    const chosen = [];
    for (let i = 0; i < spans.length; i++) {
      const cand = spans[i];
      let overlaps = false;
      for (let j = 0; j < chosen.length; j++) {
        const existing = chosen[j];
        if (cand.start < existing.end && cand.end > existing.start) {
          overlaps = true;
          break;
        }
      }
      if (!overlaps) chosen.push(cand);
    }

    // Re-sort by document position so placeholders are numbered sequentially in reading order!
    chosen.sort((a, b) => a.start - b.start);
    return chosen;
  }

  function scrubTextWithSession(rawText, session, uri, lineOffset) {
    const textStr = String(rawText == null ? '' : rawText);
    if (!textStr) return { scrubbed: '', matches: 0 };

    const lineStarts = buildLineStarts(textStr);
    const spans = collectTextSpans(textStr, { scrubLoopback: session.scrubLoopback });
    if (!spans.length) return { scrubbed: textStr, matches: 0 };

    let out = '';
    let cursor = 0;
    const baseLine = (lineOffset || 1) - 1;

    for (let i = 0; i < spans.length; i++) {
      const sp = spans[i];
      out += textStr.slice(cursor, sp.start);
      const startLine = baseLine + offsetToLine(lineStarts, sp.start);
      const entry = session.registerValue(sp.value, {
        ruleId: sp.ruleId,
        severity: sp.severity,
        prefix: sp.prefix,
        category: sp.category,
        uri: uri || 'input.log',
        startLine,
      });
      out += entry.placeholder;
      cursor = sp.end;
    }
    out += textStr.slice(cursor);
    return { scrubbed: out, matches: spans.length };
  }

  /* ---------- HAR (.har) Mode Scrubber ---------- */
  const SENSITIVE_HAR_HEADER_RE = /^(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token|x-session-token|api-key|apikey|x-secret-key)$/i;
  const SENSITIVE_QUERY_NAME_RE = /(?:token|key|secret|pass|pwd|auth|session|sid|sig|jwt|bearer|credential|code)/i;
  const COOKIE_ATTR_NAMES = new Set(['path', 'domain', 'expires', 'max-age', 'samesite', 'secure', 'httponly', 'partitioned', 'priority']);

  function classifyRawSecret(rawVal) {
    const s = String(rawVal || '');
    if (new RegExp('^' + JWT_RE.source.replace(/\\b/g, '') + '$').test(s)) {
      return { ruleId: 'LOG-RED-002', severity: 'critical', prefix: 'JWT', category: 'JSON Web Token (JWT)' };
    }
    for (let i = 0; i < CLOUD_KEY_PATTERNS.length; i++) {
      const p = CLOUD_KEY_PATTERNS[i];
      p.regex.lastIndex = 0;
      if (p.regex.test(s)) {
        return { ruleId: 'LOG-RED-001', severity: 'critical', prefix: p.prefix, category: p.category };
      }
    }
    return null;
  }

  function scrubCookieHeaderString(headerVal, session, uri, line) {
    const segments = String(headerVal || '').split(';');
    const out = segments.map((seg) => {
      const eq = seg.indexOf('=');
      if (eq === -1) return seg;
      const rawName = seg.slice(0, eq);
      const nameTrim = rawName.trim().toLowerCase();
      const rawValue = seg.slice(eq + 1).trim();
      if (!rawValue || COOKIE_ATTR_NAMES.has(nameTrim) || isAlreadyRedactedValue(rawValue)) {
        return seg;
      }
      // Keep non-sensitive cosmetic cookies like theme/locale intact unless they contain a known secret/PII
      if (/^(?:theme|locale|lang|tz|timezone|currency|consent|cookie_consent)$/i.test(nameTrim)) {
        const res = scrubTextWithSession(rawValue, session, uri, line);
        return rawName + '=' + res.scrubbed;
      }
      const exactSecret = classifyRawSecret(rawValue);
      const meta = exactSecret || {
        ruleId: 'LOG-RED-002',
        severity: 'critical',
        prefix: 'SESSION',
        category: 'HAR Cookie Session Token',
      };
      const entry = session.registerValue(rawValue, Object.assign({}, meta, { uri, startLine: line }));
      return rawName + '=' + entry.placeholder;
    });
    return out.join(';');
  }

  function scrubHarDocument(harObj, rawText, session, uri) {
    const clone = JSON.parse(JSON.stringify(harObj));
    const entries = clone.log && Array.isArray(clone.log.entries) ? clone.log.entries : [];

    for (let i = 0; i < entries.length; i++) {
      const entry = entries[i];
      if (!entry || typeof entry !== 'object') continue;
      const entryHintLine = findLineNumber(rawText, entry.startedDateTime || (entry.request && entry.request.url) || '', 1);

      if (typeof entry.serverIPAddress === 'string' && entry.serverIPAddress.trim()) {
        const ipLine = findLineNumber(rawText, entry.serverIPAddress, entryHintLine);
        entry.serverIPAddress = scrubTextWithSession(entry.serverIPAddress, session, uri, ipLine).scrubbed;
      }

      const scrubHeaderArray = (headers) => {
        if (!Array.isArray(headers)) return;
        for (let h = 0; h < headers.length; h++) {
          const hdr = headers[h];
          if (!hdr || typeof hdr.name !== 'string' || typeof hdr.value !== 'string') continue;
          const lowerName = hdr.name.trim().toLowerCase();
          const hdrLine = findLineNumber(rawText, hdr.value, entryHintLine);

          if (lowerName === 'cookie' || lowerName === 'set-cookie') {
            hdr.value = scrubCookieHeaderString(hdr.value, session, uri, hdrLine);
          } else if (lowerName === 'authorization' || lowerName === 'proxy-authorization') {
            const m = /^(Bearer|Basic|Token)\s+(.+)$/i.exec(hdr.value.trim());
            if (m && !isAlreadyRedactedValue(m[2])) {
              const token = m[2].trim();
              const exact = classifyRawSecret(token);
              const meta = exact || {
                ruleId: 'LOG-RED-002',
                severity: 'critical',
                prefix: 'BEARER',
                category: 'HAR Authorization Header Token',
              };
              const reg = session.registerValue(token, Object.assign({}, meta, { uri, startLine: hdrLine }));
              hdr.value = m[1] + ' ' + reg.placeholder;
            } else {
              hdr.value = scrubTextWithSession(hdr.value, session, uri, hdrLine).scrubbed;
            }
          } else if (SENSITIVE_HAR_HEADER_RE.test(lowerName) && !isAlreadyRedactedValue(hdr.value)) {
            const exact = classifyRawSecret(hdr.value.trim());
            const meta = exact || {
              ruleId: 'LOG-RED-001',
              severity: 'critical',
              prefix: 'API_KEY',
              category: 'HAR Sensitive Header (' + hdr.name + ')',
            };
            const reg = session.registerValue(hdr.value.trim(), Object.assign({}, meta, { uri, startLine: hdrLine }));
            hdr.value = reg.placeholder;
          } else {
            hdr.value = scrubTextWithSession(hdr.value, session, uri, hdrLine).scrubbed;
          }
        }
      };

      const scrubCookieArray = (cookies) => {
        if (!Array.isArray(cookies)) return;
        for (let c = 0; c < cookies.length; c++) {
          const ck = cookies[c];
          if (!ck || typeof ck.value !== 'string' || !ck.value.trim() || isAlreadyRedactedValue(ck.value)) continue;
          const ckLine = findLineNumber(rawText, ck.value, entryHintLine);
          const exact = classifyRawSecret(ck.value.trim());
          const meta = exact || {
            ruleId: 'LOG-RED-002',
            severity: 'critical',
            prefix: 'SESSION',
            category: 'HAR Cookie (' + (ck.name || 'cookie') + ')',
          };
          const reg = session.registerValue(ck.value.trim(), Object.assign({}, meta, { uri, startLine: ckLine }));
          ck.value = reg.placeholder;
        }
      };

      const queryReplacements = [];
      if (entry.request && typeof entry.request === 'object') {
        scrubHeaderArray(entry.request.headers);
        scrubCookieArray(entry.request.cookies);

        if (Array.isArray(entry.request.queryString)) {
          for (let q = 0; q < entry.request.queryString.length; q++) {
            const qp = entry.request.queryString[q];
            if (!qp || typeof qp.value !== 'string' || !qp.value.trim() || isAlreadyRedactedValue(qp.value)) continue;
            const qLine = findLineNumber(rawText, qp.value, entryHintLine);
            if (SENSITIVE_QUERY_NAME_RE.test(String(qp.name || ''))) {
              const orig = qp.value;
              const exact = classifyRawSecret(orig);
              const meta = exact || {
                ruleId: 'LOG-RED-007',
                severity: 'high',
                prefix: 'SECRET',
                category: 'HAR Query Parameter (' + qp.name + ')',
              };
              const reg = session.registerValue(orig, Object.assign({}, meta, { uri, startLine: qLine }));
              qp.value = reg.placeholder;
              queryReplacements.push([orig, reg.placeholder]);
            } else {
              qp.value = scrubTextWithSession(qp.value, session, uri, qLine).scrubbed;
            }
          }
        }

        if (typeof entry.request.url === 'string') {
          let nextUrl = entry.request.url;
          for (let r = 0; r < queryReplacements.length; r++) {
            const [origVal, ph] = queryReplacements[r];
            if (origVal && nextUrl.indexOf(origVal) !== -1) {
              nextUrl = nextUrl.split(origVal).join(ph);
            }
            const enc = encodeURIComponent(origVal);
            if (enc && enc !== origVal && nextUrl.indexOf(enc) !== -1) {
              nextUrl = nextUrl.split(enc).join(ph);
            }
          }
          const urlLine = findLineNumber(rawText, entry.request.url, entryHintLine);
          entry.request.url = scrubTextWithSession(nextUrl, session, uri, urlLine).scrubbed;
        }

        if (entry.request.postData && typeof entry.request.postData === 'object') {
          if (typeof entry.request.postData.text === 'string' && entry.request.postData.text) {
            const pLine = findLineNumber(rawText, JSON.stringify(entry.request.postData.text).slice(0, 40), entryHintLine);
            entry.request.postData.text = scrubTextWithSession(entry.request.postData.text, session, uri, pLine).scrubbed;
          }
          if (Array.isArray(entry.request.postData.params)) {
            for (let p = 0; p < entry.request.postData.params.length; p++) {
              const param = entry.request.postData.params[p];
              if (!param || typeof param.value !== 'string') continue;
              const pLine = findLineNumber(rawText, param.value, entryHintLine);
              if (SENSITIVE_QUERY_NAME_RE.test(String(param.name || '')) && !isAlreadyRedactedValue(param.value)) {
                const exact = classifyRawSecret(param.value);
                const meta = exact || {
                  ruleId: 'LOG-RED-007',
                  severity: 'high',
                  prefix: 'SECRET',
                  category: 'HAR Post Parameter (' + param.name + ')',
                };
                const reg = session.registerValue(param.value, Object.assign({}, meta, { uri, startLine: pLine }));
                param.value = reg.placeholder;
              } else {
                param.value = scrubTextWithSession(param.value, session, uri, pLine).scrubbed;
              }
            }
          }
        }
      }

      if (entry.response && typeof entry.response === 'object') {
        scrubHeaderArray(entry.response.headers);
        scrubCookieArray(entry.response.cookies);
        if (entry.response.content && typeof entry.response.content.text === 'string' && entry.response.content.text) {
          const rLine = findLineNumber(rawText, JSON.stringify(entry.response.content.text).slice(0, 40), entryHintLine);
          entry.response.content.text = scrubTextWithSession(entry.response.content.text, session, uri, rLine).scrubbed;
        }
      }
    }

    return JSON.stringify(clone, null, 2);
  }

  /* ---------- Zero-Dep ZIP Reader (Method 0 Stored & Method 8 Deflated) ---------- */
  async function toUint8Array(input) {
    if (input instanceof Uint8Array) return input;
    if (input instanceof ArrayBuffer) return new Uint8Array(input);
    if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
    if (input && typeof input.arrayBuffer === 'function') {
      return new Uint8Array(await input.arrayBuffer());
    }
    fail('Expected Blob, File, ArrayBuffer, or Uint8Array for ZIP archive.');
  }

  function isZipBytes(bytes) {
    return (
      bytes instanceof Uint8Array &&
      bytes.length >= 4 &&
      bytes[0] === 0x50 &&
      bytes[1] === 0x4b &&
      (bytes[2] === 0x03 || bytes[2] === 0x05 || bytes[2] === 0x07) &&
      (bytes[3] === 0x04 || bytes[3] === 0x06 || bytes[3] === 0x08)
    );
  }

  async function inflateRawBytes(compressedBytes) {
    if (typeof DecompressionStream !== 'function') {
      fail('Native DecompressionStream("deflate-raw") is required to inflate ZIP support bundles.');
    }
    const ds = new DecompressionStream('deflate-raw');
    const writer = ds.writable.getWriter();
    const reader = ds.readable.getReader();

    const writeTask = (async () => {
      await writer.write(compressedBytes);
      await writer.close();
    })();

    const readTask = (async () => {
      const chunks = [];
      let total = 0;
      while (true) {
        const res = await reader.read();
        if (res.done) break;
        const val = res.value;
        total += val.byteLength;
        if (total > MAX_INFLATED_BYTES) {
          await reader.cancel();
          fail('ZIP entry exceeds maximum safe inflated size (' + MAX_INFLATED_BYTES + ' bytes).');
        }
        chunks.push(val);
      }
      const out = new Uint8Array(total);
      let offset = 0;
      for (let i = 0; i < chunks.length; i++) {
        out.set(chunks[i], offset);
        offset += chunks[i].byteLength;
      }
      return out;
    })();

    const results = await Promise.all([writeTask, readTask]);
    return results[1];
  }

  function findEocdOffset(bytes, view) {
    const minPos = Math.max(0, bytes.length - 65557);
    let fallback = -1;
    for (let pos = bytes.length - 22; pos >= minPos; pos--) {
      if (view.getUint32(pos, true) === 0x06054b50) {
        const commentLen = view.getUint16(pos + 20, true);
        if (pos + 22 + commentLen === bytes.length) return pos;
        if (fallback === -1) fallback = pos;
      }
    }
    return fallback;
  }

  const TEXT_ENTRY_EXT_RE = /\.(?:log|jsonl|ndjson|har|env|txt|json|yml|yaml|conf|cfg|ini|csv|xml|out|err|trace)$/i;

  function looksLikeTextBytes(bytes) {
    const limit = Math.min(bytes.length, 512);
    for (let i = 0; i < limit; i++) {
      if (bytes[i] === 0x00) return false;
    }
    return true;
  }

  async function extractZipEntries(blobOrBytes) {
    const bytes = await toUint8Array(blobOrBytes);
    if (bytes.length < 22) fail('ZIP archive is truncated or empty.');
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const eocdPos = findEocdOffset(bytes, view);
    if (eocdPos < 0) fail('Invalid ZIP archive: missing End of Central Directory signature.');

    const entryCount = view.getUint16(eocdPos + 10, true);
    const cdSize = view.getUint32(eocdPos + 12, true);
    const cdOffset = view.getUint32(eocdPos + 16, true);
    if (entryCount === 0xffff || cdSize === 0xffffffff || cdOffset === 0xffffffff) {
      fail('ZIP64 archives are not supported; export a standard support bundle .zip.');
    }
    if (entryCount > MAX_ZIP_ENTRIES) {
      fail('ZIP archive exceeds maximum entry limit (' + MAX_ZIP_ENTRIES + ').');
    }
    if (cdOffset + cdSize > bytes.length) {
      fail('Invalid ZIP archive: Central Directory extends past end of file.');
    }

    const decoder = new TextDecoder('utf-8');
    const entries = [];
    let pos = cdOffset;
    let totalInflated = 0;

    for (let i = 0; i < entryCount && pos + 46 <= cdOffset + cdSize; i++) {
      const sig = view.getUint32(pos, true);
      if (sig !== 0x02014b50) fail('Corrupt ZIP Central Directory header at offset ' + pos + '.');
      const flags = view.getUint16(pos + 8, true);
      const method = view.getUint16(pos + 10, true);
      const compSize = view.getUint32(pos + 20, true);
      const uncompSize = view.getUint32(pos + 24, true);
      const nameLen = view.getUint16(pos + 28, true);
      const extraLen = view.getUint16(pos + 30, true);
      const commentLen = view.getUint16(pos + 32, true);
      const localHeaderOffset = view.getUint32(pos + 42, true);
      const nameBytes = bytes.subarray(pos + 46, pos + 46 + nameLen);
      const name = decoder.decode(nameBytes);
      pos += 46 + nameLen + extraLen + commentLen;

      if (name.endsWith('/') || name.startsWith('__MACOSX/')) continue;
      if ((flags & 0x01) !== 0) fail('Encrypted ZIP entry "' + name + '" is not supported.');
      if (uncompSize > MAX_INFLATED_BYTES) fail('ZIP entry "' + name + '" exceeds max safe size.');
      if (localHeaderOffset + 30 > bytes.length) fail('Invalid local file header offset for "' + name + '".');
      if (view.getUint32(localHeaderOffset, true) !== 0x04034b50) {
        fail('Corrupt ZIP local file header for "' + name + '".');
      }

      const lfNameLen = view.getUint16(localHeaderOffset + 26, true);
      const lfExtraLen = view.getUint16(localHeaderOffset + 28, true);
      const dataStart = localHeaderOffset + 30 + lfNameLen + lfExtraLen;
      const dataEnd = dataStart + compSize;
      if (dataEnd > bytes.length) fail('Truncated ZIP payload for "' + name + '".');

      const compressed = bytes.subarray(dataStart, dataEnd);
      let raw;
      if (method === 0) {
        raw = compressed;
      } else if (method === 8) {
        raw = await inflateRawBytes(compressed);
      } else {
        continue;
      }

      totalInflated += raw.byteLength;
      if (totalInflated > MAX_TOTAL_INFLATED_BYTES) {
        fail('Total ZIP bundle inflated size exceeds safe limit (' + MAX_TOTAL_INFLATED_BYTES + ' bytes).');
      }

      const isKnownText = TEXT_ENTRY_EXT_RE.test(name) || looksLikeTextBytes(raw);
      if (!isKnownText) continue;

      entries.push({
        name,
        size: raw.byteLength,
        compressedSize: compSize,
        method,
        bytes: raw,
        text: decoder.decode(raw),
      });
    }

    return entries;
  }

  /* ---------- External Format Detection & Parsing ---------- */
  function parseExternalFormat(raw, filename) {
    const name = String(filename || 'incident.log');
    const lower = name.toLowerCase();

    if (raw && typeof raw === 'object' && !Array.isArray(raw)) {
      if (raw.appId === 'T184' && typeof raw.input === 'string') {
        return parseExternalFormat(raw.input, 'sample-incident.log');
      }
      if (raw.log && Array.isArray(raw.log.entries)) {
        return { kind: 'har', har: raw, rawText: JSON.stringify(raw, null, 2), filename: name };
      }
      const serialized = JSON.stringify(raw, null, 2);
      return { kind: 'json', parsed: raw, rawText: serialized, filename: name };
    }

    const textStr = String(raw == null ? '' : raw);
    const trimmed = textStr.trim();
    if (!trimmed) fail('Input log or artifact is empty.');

    // Check HAR or sample.json wrapper
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && parsed.appId === 'T184' && typeof parsed.input === 'string') {
          return parseExternalFormat(parsed.input, 'sample-incident.log');
        }
        if (parsed && parsed.log && Array.isArray(parsed.log.entries)) {
          return { kind: 'har', har: parsed, rawText: textStr, filename: lower.endsWith('.har') ? name : name.replace(/\.[^.]+$/, '') + '.har' };
        }
      } catch (_) {
        // Might be JSONL starting with { on line 1
      }
    }

    // Detect JSONL
    const nonEmptyLines = trimmed.split(/\r?\n/).filter((l) => l.trim());
    let jsonLineCount = 0;
    for (let i = 0; i < Math.min(nonEmptyLines.length, 6); i++) {
      const ln = nonEmptyLines[i].trim();
      if (ln.startsWith('{') && ln.endsWith('}')) {
        try {
          JSON.parse(ln);
          jsonLineCount++;
        } catch (_) {}
      }
    }
    if (lower.endsWith('.jsonl') || lower.endsWith('.ndjson') || jsonLineCount >= 2) {
      return { kind: 'jsonl', rawText: textStr, filename: name };
    }

    // Detect .env
    if (lower.endsWith('.env') || lower.includes('.env.')) {
      return { kind: 'env', rawText: textStr, filename: name };
    }

    return { kind: 'log', rawText: textStr, filename: name };
  }

  /* ---------- Local RAM-Only Re-Hydration ---------- */
  function escapeRegExp(str) {
    return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
  }

  function dePseudonymize(scrubbedText, reverseMap) {
    if (typeof scrubbedText !== 'string') fail('Provide scrubbed text to re-hydrate.');
    if (!reverseMap || typeof reverseMap !== 'object') return scrubbedText;
    const keys = Object.keys(reverseMap).filter((k) => k && typeof reverseMap[k] === 'string');
    if (!keys.length) return scrubbedText;
    // Longest key first to be completely safe
    keys.sort((a, b) => b.length - a.length);
    const pattern = new RegExp(keys.map(escapeRegExp).join('|'), 'g');
    return scrubbedText.replace(pattern, (match) => {
      return Object.prototype.hasOwnProperty.call(reverseMap, match) ? reverseMap[match] : match;
    });
  }

  /* ---------- Finalize Result Builder ---------- */
  function computeCaseGate(findings) {
    const list = Array.isArray(findings) ? findings : [];
    if (list.some((f) => f.severity === 'critical')) return 'Blocked';
    if (list.some((f) => f.severity === 'high')) return 'Review required';
    if (list.some((f) => f.severity === 'medium')) return 'Review';
    return 'Ready';
  }

  function buildScrubbedFilename(sourceUri, format) {
    const base = String(sourceUri || 'incident.log').split(/[\\/]/).pop() || 'incident.log';
    if (format === 'zip-bundle') {
      return base.replace(/\.zip$/i, '') + '.scrubbed-bundle.txt';
    }
    if (format === 'har') {
      return base.replace(/\.har$/i, '') + '.scrubbed.har';
    }
    if (format === 'jsonl') {
      return base.replace(/\.(?:jsonl|ndjson)$/i, '') + '.scrubbed.jsonl';
    }
    if (format === 'env') {
      return base + '.scrubbed';
    }
    const dot = base.lastIndexOf('.');
    if (dot > 0) return base.slice(0, dot) + '.scrubbed' + base.slice(dot);
    return base + '.scrubbed.log';
  }

  function finalizeSessionResult(session, fileRecords, format, primaryUri) {
    session.syncFindingHitCounts();
    const sortedFindings = session.findings
      .slice()
      .sort((a, b) => {
        const sevDiff = (SEVERITY_ORDER[a.severity] ?? 2) - (SEVERITY_ORDER[b.severity] ?? 2);
        if (sevDiff !== 0) return sevDiff;
        if (a.uri !== b.uri) return a.uri.localeCompare(b.uri);
        return (a.startLine || 1) - (b.startLine || 1);
      });

    const pseudonymMap = session.ledger.map((e) => ({
      placeholder: e.placeholder,
      category: e.category,
      ruleId: e.ruleId,
      severity: e.severity,
      hits: e.hits,
      maskedPreview: e.maskedPreview,
      firstLine: e.firstLine,
      firstUri: e.firstUri,
    }));

    const totalHits = pseudonymMap.reduce((acc, item) => acc + item.hits, 0);
    const critical = sortedFindings.filter((f) => f.severity === 'critical').length;
    const high = sortedFindings.filter((f) => f.severity === 'high').length;
    const medium = sortedFindings.filter((f) => f.severity === 'medium').length;
    const low = sortedFindings.filter((f) => f.severity === 'low').length;
    const totalLines = fileRecords.reduce((acc, f) => acc + f.lines, 0);
    const gate = computeCaseGate(sortedFindings);

    const artifact =
      fileRecords.length === 1
        ? fileRecords[0].scrubbedText
        : fileRecords
            .map((f) => '===== FILE: ' + f.name + ' (' + f.findingsCount + ' redactions) =====\n' + f.scrubbedText)
            .join('\n\n');

    const baseSummary =
      totalHits > 0
        ? 'Redacted ' +
          totalHits +
          ' secret/PII hit' +
          (totalHits === 1 ? '' : 's') +
          ' (' +
          pseudonymMap.length +
          ' unique correlated entit' +
          (pseudonymMap.length === 1 ? 'y' : 'ies') +
          ', ' +
          critical +
          ' critical) across ' +
          fileRecords.length +
          ' file' +
          (fileRecords.length === 1 ? '' : 's') +
          ' (' +
          totalLines +
          ' lines).'
        : 'Zero secrets or PII leaks detected across ' +
          fileRecords.length +
          ' file' +
          (fileRecords.length === 1 ? '' : 's') +
          ' (' +
          totalLines +
          ' lines). Safe to share.';

    const metrics = [
      { label: 'Secrets & PII Redacted', value: String(totalHits), tone: totalHits ? 'bad' : 'good' },
      { label: 'Unique Entities', value: String(pseudonymMap.length), tone: pseudonymMap.length ? 'warn' : 'good' },
      { label: 'Critical Leaks', value: String(critical), tone: critical ? 'bad' : 'good' },
      {
        label: fileRecords.length > 1 ? 'Files / Lines' : 'Lines Scanned',
        value: fileRecords.length > 1 ? fileRecords.length + ' / ' + totalLines : String(totalLines),
        tone: 'neutral',
      },
      { label: 'Case gate', value: gate, tone: gate === 'Blocked' ? 'bad' : gate === 'Ready' ? 'good' : 'warn' },
    ];

    return {
      summary: clip('Case ' + SPEC.case.id + ' · ' + gate + ': ' + baseSummary, 1200),
      metrics,
      findings: sortedFindings,
      artifact,
      scrubbedOutput: artifact,
      format,
      suggestedFilename: buildScrubbedFilename(primaryUri, format),
      pseudonymMap,
      reverseMap: session.reverseMap,
      filesScanned: fileRecords,
      stats: {
        totalHits,
        uniqueEntities: pseudonymMap.length,
        critical,
        high,
        medium,
        low,
        linesScanned: totalLines,
        filesScanned: fileRecords.length,
        scrubLoopback: session.scrubLoopback,
      },
      tags: [SPEC.categoryLabel, SPEC.mode, format],
      case: Object.assign({}, SPEC.case, { gate }),
    };
  }

  /* ---------- Core Synchronous Engine: run(input, options) ---------- */
  function runEngine(input, options) {
    if (input == null) fail('Provide raw log text, JSONL, .env, or Chrome .har capture first.');
    const opts = options && typeof options === 'object' ? options : {};
    const sourceUri = String(opts.sourceUri || 'incident.log');

    if (typeof input === 'string') {
      if (!input.trim()) fail('Log evidence cannot be empty.');
      if (input.length > MAX_INPUT_CHARS) fail('Input exceeds safe 5 MB browser limit.');
    }

    const parsed = parseExternalFormat(input, sourceUri);
    const session = createRedactionSession(opts);
    const uri = opts.sourceUri || parsed.filename || 'incident.log';

    let scrubbedText = '';
    if (parsed.kind === 'har') {
      scrubbedText = scrubHarDocument(parsed.har, parsed.rawText, session, uri);
    } else {
      scrubbedText = scrubTextWithSession(parsed.rawText, session, uri, 1).scrubbed;
    }

    const lines = parsed.rawText.split(/\r?\n/).length;
    const fileRecord = {
      name: uri,
      uri,
      format: parsed.kind,
      lines,
      findingsCount: session.findings.length,
      scrubbedText,
    };

    return finalizeSessionResult(session, [fileRecord], parsed.kind, uri);
  }

  /* ---------- Dual-Runtime SARIF 2.1.0 & PR Markdown ---------- */
  function mapSeverityToSarif(rawSev) {
    const s = String(rawSev || 'warning').toLowerCase();
    if (s === 'critical' || s === 'high' || s === 'error') return 'error';
    if (s === 'low' || s === 'info' || s === 'note') return 'note';
    return 'warning';
  }

  function findingsToDiagnostics(findings, fallbackUri) {
    return (Array.isArray(findings) ? findings : []).map((f, idx) => ({
      ruleId: f.ruleId || 'LOG-RED-' + String(idx + 1).padStart(3, '0'),
      title: f.title || 'Secret or PII Leak Detected',
      severity: mapSeverityToSarif(f.severity),
      uri: f.uri || fallbackUri || 'incident.log',
      startLine: Number.isInteger(f.startLine) && f.startLine > 0 ? f.startLine : 1,
      message: f.detail || f.title || 'Sensitive token detected in log stream.',
      fixPatch: f.fixPatch || null,
    }));
  }

  function resolveDiagnostics(result, sourceUri) {
    if (!result || typeof result !== 'object') {
      fail('Expected analysis result or run() output.');
    }
    if (Array.isArray(result.diagnostics)) {
      return {
        status: String((result.summary && result.summary.status) || 'pass'),
        summaryText: String((result.summary && result.summary.text) || (result.legacyResult && result.legacyResult.summary) || ''),
        diagnostics: result.diagnostics.map((d) =>
          Object.assign({}, d, {
            uri: d.uri || sourceUri || 'incident.log',
            startLine: Number.isInteger(d.startLine) && d.startLine > 0 ? d.startLine : 1,
          }),
        ),
      };
    }
    const diagnostics = findingsToDiagnostics(result.findings, sourceUri);
    const errorCount = diagnostics.filter((d) => d.severity === 'error').length;
    const gate = String((result.case && result.case.gate) || '').toLowerCase();
    return {
      status: errorCount > 0 || gate === 'blocked' ? 'fail' : 'pass',
      summaryText: String(result.summary || ''),
      diagnostics,
    };
  }

  function toSarif(result, sourceUri) {
    const resolved = resolveDiagnostics(result, sourceUri);
    const rulesMap = new Map();
    for (let i = 0; i < resolved.diagnostics.length; i++) {
      const d = resolved.diagnostics[i];
      if (!rulesMap.has(d.ruleId)) {
        rulesMap.set(d.ruleId, {
          id: d.ruleId,
          shortDescription: { text: d.title || d.ruleId },
          help: { text: d.fixPatch ? 'Suggested redaction:\n' + d.fixPatch : d.message },
        });
      }
    }

    return {
      $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
      version: '2.1.0',
      runs: [
        {
          tool: {
            driver: {
              name: '@navigatorslab/' + TOOL_META.id.toLowerCase() + '-' + TOOL_META.slug,
              version: TOOL_META.version,
              informationUri: 'https://navigatorslab.com/#catalog',
              rules: Array.from(rulesMap.values()),
            },
          },
          results: resolved.diagnostics.map((d) => ({
            ruleId: d.ruleId,
            level: d.severity === 'error' ? 'error' : d.severity === 'warning' ? 'warning' : 'note',
            message: { text: d.message },
            locations: [
              {
                physicalLocation: {
                  artifactLocation: { uri: d.uri || sourceUri || 'incident.log' },
                  region: { startLine: Math.max(1, d.startLine || 1) },
                },
              },
            ],
          })),
        },
      ],
    };
  }

  function escapeMdCell(val) {
    return String(val == null ? '' : val)
      .replace(/\r?\n/g, ' ')
      .replace(/\|/g, '\\|')
      .trim();
  }

  function toMarkdown(result, sourceUri) {
    const resolved = resolveDiagnostics(result, sourceUri);
    const statusLabel = resolved.status.toUpperCase();
    const lines = ['### ' + TOOL_META.id + ' · ' + TOOL_META.title + ' (' + statusLabel + ')'];
    if (resolved.summaryText) {
      lines.push('');
      lines.push('> ' + resolved.summaryText);
    }
    lines.push('');
    lines.push('| Severity | Rule | Location | Finding |');
    lines.push('| :--- | :--- | :--- | :--- |');
    if (!resolved.diagnostics.length) {
      lines.push('| `PASS` | `-` | `' + escapeMdCell(sourceUri || 'incident.log') + '` | Zero secret or PII leaks detected. |');
    } else {
      resolved.diagnostics.slice(0, 40).forEach((d) => {
        lines.push(
          '| `' +
            String(d.severity || 'note').toUpperCase() +
            '` | `' +
            escapeMdCell(d.ruleId) +
            '` | `' +
            escapeMdCell(d.uri || sourceUri || 'incident.log') +
            ':' +
            Math.max(1, d.startLine || 1) +
            '` | ' +
            escapeMdCell(d.message) +
            ' |',
        );
      });
    }
    return lines.join('\n');
  }

  /* ---------- Async Multi-File & ZIP Bundle Artifact Analyzer ---------- */
  async function readItemBytes(item) {
    if (item && item.bytes != null) return toUint8Array(item.bytes);
    if (item && item.blob != null) return toUint8Array(item.blob);
    return null;
  }

  async function readItemText(item) {
    if (item && typeof item.text === 'string') return item.text;
    const bytes = await readItemBytes(item);
    if (bytes) return new TextDecoder('utf-8').decode(bytes);
    fail('Artifact "' + ((item && item.name) || 'unnamed') + '" missing text, bytes, or blob.');
  }

  async function analyzeArtifact(files, options) {
    const t0 = nowMs();
    const opts = options && typeof options === 'object' ? options : {};
    const list = Array.isArray(files) ? files : files ? [files] : [];
    if (!list.length) fail('Provide at least one log, HAR, env, or ZIP support bundle file.');

    const expandedItems = [];
    let hasZip = false;
    let primaryName = String(opts.sourceUri || (list[0] && list[0].name) || 'incident.log');

    for (let i = 0; i < list.length; i++) {
      const item = list[i];
      const name = String((item && item.name) || 'file-' + (i + 1) + '.log');
      const lower = name.toLowerCase();
      const bytes = await readItemBytes(item);
      if (lower.endsWith('.zip') || (bytes && isZipBytes(bytes))) {
        hasZip = true;
        const zipEntries = await extractZipEntries(bytes || item.blob);
        if (!zipEntries.length) {
          fail('ZIP archive "' + name + '" contained no readable text/log/HAR entries.');
        }
        for (let z = 0; z < zipEntries.length; z++) {
          const ze = zipEntries[z];
          expandedItems.push({
            name: ze.name,
            uri: name + '#' + ze.name,
            rawText: ze.text,
          });
        }
      } else {
        const rawText = await readItemText(item);
        expandedItems.push({
          name,
          uri: name,
          rawText,
        });
      }
    }

    // One shared pseudonymization session across EVERY entry so <IPV4_01>/<JWT_01> stay correlated across files!
    const session = createRedactionSession(opts);
    const fileRecords = [];
    let detectedFormat = hasZip ? 'zip-bundle' : 'log';

    for (let i = 0; i < expandedItems.length; i++) {
      const entry = expandedItems[i];
      const beforeFindings = session.findings.length;
      const parsed = parseExternalFormat(entry.rawText, entry.name);
      if (!hasZip && expandedItems.length === 1) {
        detectedFormat = parsed.kind;
      }

      let scrubbedText;
      if (parsed.kind === 'har') {
        scrubbedText = scrubHarDocument(parsed.har, parsed.rawText, session, entry.uri);
      } else {
        scrubbedText = scrubTextWithSession(parsed.rawText, session, entry.uri, 1).scrubbed;
      }

      fileRecords.push({
        name: entry.name,
        uri: entry.uri,
        format: parsed.kind,
        lines: parsed.rawText.split(/\r?\n/).length,
        findingsCount: session.findings.length - beforeFindings,
        scrubbedText,
      });
    }

    const legacyResult = finalizeSessionResult(session, fileRecords, detectedFormat, primaryName);
    const diagnostics = findingsToDiagnostics(legacyResult.findings, primaryName);
    const errorCount = diagnostics.filter((d) => d.severity === 'error').length;
    const warningCount = diagnostics.filter((d) => d.severity === 'warning').length;
    const noteCount = diagnostics.length - errorCount - warningCount;
    const status = errorCount > 0 || legacyResult.case.gate === 'Blocked' ? 'fail' : 'pass';
    const durationMs = Math.max(0, Math.round(nowMs() - t0));

    return {
      summary: {
        status,
        errorCount,
        warningCount,
        noteCount,
        durationMs,
        text: legacyResult.summary,
      },
      diagnostics,
      visualModel: {
        metrics: legacyResult.metrics,
        case: legacyResult.case,
        format: legacyResult.format,
        filesScanned: legacyResult.filesScanned,
        pseudonymMap: legacyResult.pseudonymMap,
        scrubbedOutput: legacyResult.artifact,
        stats: legacyResult.stats,
      },
      legacyResult,
    };
  }

  return {
    TOOL_META,
    SPEC,
    run: runEngine,
    parseExternalFormat,
    extractZipEntries,
    dePseudonymize,
    analyzeArtifact,
    toSarif,
    toMarkdown,
    version: TOOL_META.version,
  };
});
