const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const zlib = require('node:zlib');
const {
  TOOL_META,
  SPEC,
  run,
  parseExternalFormat,
  extractZipEntries,
  dePseudonymize,
  analyzeArtifact,
  toSarif,
  toMarkdown,
} = require('./logic.js');
const sample = require('./sample.json');

function crc32(buf) {
  let crc = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    crc ^= buf[i];
    for (let j = 0; j < 8; j++) {
      crc = (crc >>> 1) ^ (0xedb88320 & -(crc & 1));
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function buildZip(entries) {
  const localParts = [];
  const centralParts = [];
  let offset = 0;

  for (const entry of entries) {
    const nameBuf = Buffer.from(entry.name, 'utf8');
    const rawBuf = Buffer.from(entry.content, 'utf8');
    const useDeflate = entry.method !== 0;
    const method = useDeflate ? 8 : 0;
    const compBuf = useDeflate ? zlib.deflateRawSync(rawBuf) : rawBuf;
    const crc = crc32(rawBuf);

    const local = Buffer.alloc(30 + nameBuf.length);
    local.writeUInt32LE(0x04034b50, 0);
    local.writeUInt16LE(20, 4);
    local.writeUInt16LE(0, 6);
    local.writeUInt16LE(method, 8);
    local.writeUInt16LE(0, 10);
    local.writeUInt16LE(0, 12);
    local.writeUInt32LE(crc, 14);
    local.writeUInt32LE(compBuf.length, 18);
    local.writeUInt32LE(rawBuf.length, 22);
    local.writeUInt16LE(nameBuf.length, 26);
    local.writeUInt16LE(0, 28);
    nameBuf.copy(local, 30);

    const central = Buffer.alloc(46 + nameBuf.length);
    central.writeUInt32LE(0x02014b50, 0);
    central.writeUInt16LE(20, 4);
    central.writeUInt16LE(20, 6);
    central.writeUInt16LE(0, 8);
    central.writeUInt16LE(method, 10);
    central.writeUInt16LE(0, 12);
    central.writeUInt16LE(0, 14);
    central.writeUInt32LE(crc, 16);
    central.writeUInt32LE(compBuf.length, 20);
    central.writeUInt32LE(rawBuf.length, 24);
    central.writeUInt16LE(nameBuf.length, 28);
    central.writeUInt16LE(0, 30);
    central.writeUInt16LE(0, 32);
    central.writeUInt16LE(0, 34);
    central.writeUInt16LE(0, 36);
    central.writeUInt32LE(0, 38);
    central.writeUInt32LE(offset, 42);
    nameBuf.copy(central, 46);

    localParts.push(local, compBuf);
    centralParts.push(central);
    offset += local.length + compBuf.length;
  }

  const centralDir = Buffer.concat(centralParts);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entries.length, 8);
  eocd.writeUInt16LE(entries.length, 10);
  eocd.writeUInt32LE(centralDir.length, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return new Uint8Array(Buffer.concat([...localParts, centralDir, eocd]));
}

test(`${SPEC.id} sample workflow completes`, () => {
  const result = run(sample.input);
  assert.equal(typeof result.summary, 'string');
  assert.ok(result.summary.length > 10);
  assert.ok(Array.isArray(result.metrics));
  assert.ok(result.metrics.length >= 4);
  assert.ok(Array.isArray(result.findings));
  assert.ok(result.findings.length >= sample.expectedMinFindings, 'sample should exercise at least one review path');
  assert.equal(typeof result.artifact, 'string');
  assert.ok(result.artifact.length > 100);
});

test(`${SPEC.id} rejects empty evidence`, () => {
  assert.throws(() => run(null));
  assert.throws(() => run(''));
  assert.throws(() => run('   \n  '));
});

test(`${SPEC.id} metadata, TOOL_META, and sample agree`, () => {
  assert.equal(SPEC.id, 'T184');
  assert.equal(SPEC.name, 'Log Redactor');
  assert.equal(SPEC.mode, 'text');
  assert.equal(SPEC.categoryLabel, 'Logs & reliability');
  assert.equal(SPEC.id, sample.appId);
  assert.equal(SPEC.name, sample.name);
  assert.equal(SPEC.mode, sample.mode);
  assert.equal(sample.expectedMinFindings, 1);
  assert.equal(TOOL_META.id, 'T184');
  assert.equal(TOOL_META.version, '3.5.0');
  assert.ok(SPEC.problem.length > 10);
  assert.ok(SPEC.solution.length > 10);
  assert.ok(SPEC.workflow.length >= 3);
  assert.equal(SPEC.presets.length, 4);
});

test('T184 exposes its catalog case gate', () => {
  const result = run(sample.input);
  assert.equal(result.case.id, 'CASE-T184');
  assert.equal(result.case.id, SPEC.case.id);
  assert.equal(result.case.gate, result.metrics.find((metric) => metric.label === 'Case gate').value);
  assert.ok(['Blocked', 'Review required', 'Review', 'Ready'].includes(result.case.gate));
  assert.equal(result.case.gate, 'Blocked');
  assert.ok(result.case.failure.length > 10);
  assert.ok(result.case.objective.length > 10);
  assert.ok(Array.isArray(result.case.acceptance) && result.case.acceptance.length === 3);
});

test('T184 correlates repeated JWTs, client IPs, and emails, enforces Luhn card check, and scrubs cloud keys/DB URIs/SSNs/passwords', () => {
  const result = run(sample.input);
  const scrubbed = result.artifact;
  const rules = new Set(result.findings.map((f) => f.ruleId));

  // Every rule family exercised on sample incident log
  for (const r of ['LOG-RED-001', 'LOG-RED-002', 'LOG-RED-003', 'LOG-RED-004', 'LOG-RED-005', 'LOG-RED-006', 'LOG-RED-007']) {
    assert.ok(rules.has(r), `Expected rule ${r} to fire`);
  }

  // Correlated placeholders reused consistently across multiple lines
  const ipEntry = result.pseudonymMap.find((p) => p.placeholder === '<IPV4_01>');
  const jwtEntry = result.pseudonymMap.find((p) => p.placeholder === '<JWT_01>');
  const emailEntry = result.pseudonymMap.find((p) => p.placeholder === '<EMAIL_01>');
  assert.ok(ipEntry && ipEntry.hits === 3, 'Expected client IP 203.0.113.42 to correlate 3 hits into <IPV4_01>');
  assert.ok(jwtEntry && jwtEntry.hits === 2, 'Expected JWT to correlate 2 hits into <JWT_01>');
  assert.ok(emailEntry && emailEntry.hits === 2, 'Expected email to correlate 2 hits into <EMAIL_01>');

  // Luhn-valid card scrubbed, invalid 16-digit tracking ID NOT falsely flagged!
  assert.ok(scrubbed.includes('card=<CARD_01>'), 'Valid Luhn payment card must be scrubbed');
  assert.ok(!scrubbed.includes('4532-0151-1283-0366'), 'Raw payment card must not remain');
  assert.ok(scrubbed.includes('tracking_id=9841029384756123'), 'Invalid Luhn 16-digit tracking_id must NOT be falsely flagged');

  // Secrets fully eliminated from scrubbed output
  for (const rawSecret of [
    'AKIAIOSFODNN7EXAMPLE',
    'sk-proj-demoLogKey00112233445566778899AABB',
    'ghp_demoLogToken1234567890abcdef123456',
    'sk_test_demoStripeKey9988776655443322',
    'Pr0dDbPass!2026',
    'sess_prod_8a91c2f7d4e6b012',
    '482-73-9104',
    'elena.vance@acme.example',
    'FallbackRelay!9821',
    '203.0.113.42',
  ]) {
    assert.ok(!scrubbed.includes(rawSecret), `Scrubbed output leaked raw value: ${rawSecret}`);
  }
  assert.ok(scrubbed.includes('<AWS_KEY_01>'));
  assert.ok(scrubbed.includes('<OPENAI_KEY_01>'));
  assert.ok(scrubbed.includes('<GITHUB_PAT_01>'));
  assert.ok(scrubbed.includes('<STRIPE_KEY_01>'));
  assert.ok(scrubbed.includes('<DB_URI_01>'));
  assert.ok(scrubbed.includes('password=<SECRET_01>'));
});

test('T184 clean sanitized log reaches Ready with 0 findings and respects scrubLoopback option', () => {
  const cleanRes = run(SPEC.presets[1].input);
  assert.equal(cleanRes.case.gate, 'Ready');
  assert.equal(cleanRes.findings.length, 0);
  assert.equal(cleanRes.pseudonymMap.length, 0);
  assert.ok(cleanRes.artifact.includes('127.0.0.1'));

  const strictIpRes = run(SPEC.presets[1].input, { scrubLoopback: true });
  assert.equal(strictIpRes.case.gate, 'Review');
  assert.ok(strictIpRes.findings.length >= 2);
  assert.ok(!strictIpRes.artifact.includes('127.0.0.1'));
  assert.ok(strictIpRes.artifact.includes('<IPV4_01>'));
});

test('T184 scrubs structured JSONL + multiline/escaped PEM blocks + MongoDB URI + IPv6', () => {
  const res = run(SPEC.presets[3].input, { sourceUri: 'app-events.jsonl' });
  assert.equal(res.case.gate, 'Blocked');
  assert.equal(res.format, 'jsonl');
  assert.ok(res.artifact.includes('<PEM_BLOCK_01>'));
  assert.ok(res.artifact.includes('<PEM_BLOCK_02>'));
  assert.ok(res.artifact.includes('<DB_URI_01>'));
  assert.ok(res.artifact.includes('<SLACK_TOKEN_01>'));
  assert.ok(res.artifact.includes('<HF_TOKEN_01>'));
  assert.ok(res.artifact.includes('<GOOGLE_KEY_01>'));
  assert.ok(res.artifact.includes('<GITLAB_PAT_01>'));
  assert.ok(res.artifact.includes('<IPV6_01>'));
  assert.ok(!res.artifact.includes('MIIEvQIBADAN'));
  assert.ok(!res.artifact.includes('M1grate$ecret99'));
  // First 3 lines remain valid JSON after redaction
  const lines = res.artifact.split('\n');
  assert.doesNotThrow(() => JSON.parse(lines[0]));
  assert.doesNotThrow(() => JSON.parse(lines[1]));
  assert.doesNotThrow(() => JSON.parse(lines[2]));
});

test('T184 Chrome .har mode scrubs cookies, Bearer JWT, API keys, queryString tokens, and bodies while staying valid JSON', () => {
  const parsedInfo = parseExternalFormat(SPEC.presets[2].input, 'checkout-session.har');
  assert.equal(parsedInfo.kind, 'har');

  const res = run(SPEC.presets[2].input, { sourceUri: 'checkout-session.har' });
  assert.equal(res.format, 'har');
  assert.equal(res.case.gate, 'Blocked');

  let scrubbedHar;
  assert.doesNotThrow(() => {
    scrubbedHar = JSON.parse(res.artifact);
  }, 'Scrubbed HAR output must remain valid parseable JSON');

  const entry = scrubbedHar.log.entries[0];
  const authHeader = entry.request.headers.find((h) => h.name === 'Authorization').value;
  const cookieHeader = entry.request.headers.find((h) => h.name === 'Cookie').value;
  const setCookieHeader = entry.response.headers.find((h) => h.name === 'Set-Cookie').value;
  const qsToken = entry.request.queryString.find((q) => q.name === 'access_token').value;

  assert.equal(authHeader, 'Bearer <JWT_01>');
  assert.ok(cookieHeader.includes('session=<SESSION_01>'));
  assert.ok(setCookieHeader.includes('session=<SESSION_01>'), 'Set-Cookie must reuse correlated <SESSION_01>');
  assert.ok(setCookieHeader.includes('HttpOnly; Secure'), 'Cookie security flags must be preserved');
  assert.equal(entry.request.cookies[0].value, '<SESSION_01>');
  assert.equal(entry.response.cookies[0].value, '<SESSION_01>');
  assert.match(qsToken, /^<SECRET_\d{2}>$/);
  assert.ok(entry.request.url.includes(qsToken), 'Query token in request.url must match correlated placeholder');
  assert.ok(!res.artifact.includes('sess_har_55f19a8bc712'));
  assert.ok(!res.artifact.includes('tok_query_live_982173645'));
  assert.ok(!res.artifact.includes('UserPass!8812'));
  assert.ok(!res.artifact.includes('4532-0151-1283-0366'));
});

test('T184 extracts deflated .zip support bundle and correlates <IPV4_01> and <JWT_01> across nginx.log and app.jsonl', async () => {
  const sharedIp = '198.51.100.77';
  const sharedJwt =
    'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.' +
    'eyJzdWIiOiJ1c3JfOTkwMSIsInRlbmFudCI6ImFjY291bnRfNSJ9.' +
    'abcDEF0123456789_xyzSignatureToken';

  const nginxLog = [
    `${sharedIp} - - [12/Nov/2026:08:15:01 +0000] "POST /api/orders HTTP/2" 502 141 "-" "curl/8.7" auth="Bearer ${sharedJwt}"`,
    `${sharedIp} - - [12/Nov/2026:08:15:04 +0000] "POST /api/orders HTTP/2" 503 141 "-" "curl/8.7" email=maria@ops.example`,
  ].join('\n');

  const appJsonl = [
    JSON.stringify({ svc: 'orders', level: 'error', client_ip: sharedIp, jwt: sharedJwt, aws: 'AKIAIOSFODNN7EXAMPLE' }),
    JSON.stringify({ svc: 'orders', level: 'warn', actor: 'maria@ops.example', retry: 2 }),
  ].join('\n');

  const zipBytes = buildZip([
    { name: 'logs/nginx.log', content: nginxLog, method: 8 },
    { name: 'logs/app.jsonl', content: appJsonl, method: 8 },
  ]);

  const extracted = await extractZipEntries(zipBytes);
  assert.equal(extracted.length, 2);
  assert.equal(extracted[0].name, 'logs/nginx.log');
  assert.equal(extracted[1].name, 'logs/app.jsonl');

  const analysis = await analyzeArtifact([{ name: 'incident-bundle.zip', bytes: zipBytes }]);
  assert.equal(analysis.summary.status, 'fail');
  assert.equal(analysis.legacyResult.format, 'zip-bundle');
  assert.equal(analysis.legacyResult.filesScanned.length, 2);

  const nginxScrubbed = analysis.legacyResult.filesScanned[0].scrubbedText;
  const appScrubbed = analysis.legacyResult.filesScanned[1].scrubbedText;

  // Same placeholders across BOTH files!
  assert.ok(nginxScrubbed.includes('<IPV4_01>'));
  assert.ok(appScrubbed.includes('<IPV4_01>'), 'app.jsonl must share <IPV4_01> with nginx.log');
  assert.ok(nginxScrubbed.includes('<JWT_01>'));
  assert.ok(appScrubbed.includes('<JWT_01>'), 'app.jsonl must share <JWT_01> with nginx.log');
  assert.ok(nginxScrubbed.includes('<EMAIL_01>'));
  assert.ok(appScrubbed.includes('<EMAIL_01>'), 'app.jsonl must share <EMAIL_01> with nginx.log');

  // Verify hit counts summed across files
  const ipRow = analysis.legacyResult.pseudonymMap.find((p) => p.placeholder === '<IPV4_01>');
  const jwtRow = analysis.legacyResult.pseudonymMap.find((p) => p.placeholder === '<JWT_01>');
  assert.equal(ipRow.hits, 3);
  assert.equal(jwtRow.hits, 2);

  // Zero plaintext leakage
  assert.ok(!analysis.legacyResult.artifact.includes(sharedIp));
  assert.ok(!analysis.legacyResult.artifact.includes(sharedJwt));
  assert.ok(!analysis.legacyResult.artifact.includes('AKIAIOSFODNN7EXAMPLE'));
});

test('T184 dePseudonymize() performs lossless local round-trip restoration', () => {
  const res = run(sample.input);
  const restoredFull = dePseudonymize(res.artifact, res.reverseMap);
  assert.equal(restoredFull, sample.input, 'Full round-trip restoration must match exact original input');

  const llmReply = 'Root cause: client <IPV4_01> hit 503 after <EMAIL_01> failed auth with <JWT_01>.';
  const restoredReply = dePseudonymize(llmReply, res.reverseMap);
  assert.ok(restoredReply.includes('203.0.113.42'));
  assert.ok(restoredReply.includes('elena.vance@acme.example'));
  assert.ok(restoredReply.includes('eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9'));
});

test('T184 toSarif() (OASIS 2.1.0) and toMarkdown() emit safe zero-secret diagnostics', () => {
  const res = run(sample.input, { sourceUri: 'checkout-incident.log' });
  const sarif = toSarif(res, 'checkout-incident.log');
  assert.equal(sarif.version, '2.1.0');
  assert.equal(sarif.runs[0].tool.driver.name, '@navigatorslab/t184-log-redactor');
  assert.equal(sarif.runs[0].tool.driver.version, '3.5.0');
  assert.ok(sarif.runs[0].results.length >= 10);
  const sarifText = JSON.stringify(sarif);
  assert.ok(!sarifText.includes('Pr0dDbPass!2026'), 'SARIF output must NEVER expose raw passwords');
  assert.ok(!sarifText.includes('sk_test_demoStripeKey9988776655443322'), 'SARIF output must NEVER expose raw API keys');

  const md = toMarkdown(res, 'checkout-incident.log');
  assert.ok(md.includes('T184 · Log & Support-Bundle Redactor (FAIL)'));
  assert.ok(md.includes('LOG-RED-001'));
  assert.ok(!md.includes('Pr0dDbPass!2026'), 'PR Markdown must NEVER expose raw passwords');
});

test('T184 enforces strict CSP and zero innerHTML / inline script / inline style', () => {
  const htmlPath = fs.existsSync(path.join(__dirname, 'demo.html'))
    ? path.join(__dirname, 'demo.html')
    : path.join(__dirname, 'index.html');
  const appPath = fs.existsSync(path.join(__dirname, 'app.js'))
    ? path.join(__dirname, 'app.js')
    : path.join(__dirname, 'assets', 'app.js');
  const html = fs.readFileSync(htmlPath, 'utf8');
  const appJs = fs.readFileSync(appPath, 'utf8');
  assert.ok(
    html.includes("script-src 'self'") && html.includes("base-uri 'none'") && html.includes("form-action 'none'"),
    'App HTML must include strict CSP meta header',
  );
  assert.ok(!/\bstyle\s*=\s*["']/i.test(html), 'App HTML must not contain inline style attributes');
  assert.ok(!/<script(?![^>]*\bsrc=)[^>]*>/i.test(html), 'App HTML must not contain inline scripts');
  assert.ok(!/\binnerHTML\b/.test(appJs), 'app.js must never use innerHTML');
});
