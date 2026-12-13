/* T184 Log & Support-Bundle Redactor — Strict-CSP Pure DOM UI (zero unsafe HTML sinks, zero inline styles, zero network calls) */
(function () {
  'use strict';

  const Tool = window.Tool;
  const spec = Tool.SPEC;

  const deck = document.getElementById('input-deck');
  const presetBar = document.getElementById('preset-bar');
  const textarea = document.getElementById('log-input');
  const formatPill = document.getElementById('format-pill');
  const linePill = document.getElementById('line-pill');
  const bundlePill = document.getElementById('bundle-pill');
  const scrubLoopbackCheckbox = document.getElementById('scrub-loopback');
  const statusEl = document.getElementById('status');
  const resultStage = document.getElementById('result-stage');
  const runBtn = document.getElementById('run-btn');
  const loadSampleBtn = document.getElementById('load-sample');
  const downloadFixtureBtn = document.getElementById('download-fixture');
  const clearBtn = document.getElementById('clear-btn');

  let activePresetId = spec.presets[0].id;
  let activeSourceName = spec.presets[0].filename || 'checkout-incident.log';
  let activeBundleFiles = null; // Array<{ name, bytes | text }> when a .zip or multi-file drop is active
  let lastResult = null;

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function emitTelemetry(ev, sz, sev, dur) {
    try {
      window.dispatchEvent(
        new CustomEvent('nl:telemetry', {
          detail: {
            v: 1,
            tool: 'T184',
            ev,
            sz: sz || 'na',
            sev: sev || 'na',
            dur: dur || 'na',
          },
        }),
      );
    } catch (_) {
      // Ignore if CustomEvent is unavailable
    }
  }

  function sizeBucket(bytes) {
    if (bytes < 100 * 1024) return 'xs';
    if (bytes < 1024 * 1024) return 'sm';
    if (bytes < 10 * 1024 * 1024) return 'md';
    return 'lg';
  }

  function durBucket(ms) {
    if (ms < 50) return 'fast';
    if (ms <= 250) return 'ok';
    return 'slow';
  }

  function setStatus(msg, tone) {
    statusEl.textContent = msg;
    statusEl.dataset.tone = tone || 'neutral';
  }

  function downloadBlob(filename, content, mime) {
    const blob = new Blob([content], { type: mime || 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function fallbackCopy(text) {
    const ta = document.createElement('textarea');
    ta.value = text;
    ta.setAttribute('readonly', '');
    ta.className = 'sr-copy-buffer';
    document.body.appendChild(ta);
    ta.select();
    try {
      document.execCommand('copy');
    } catch (_) {}
    ta.remove();
  }

  function copyText(text, btn, doneLabel) {
    const original = btn.textContent;
    const finish = () => {
      btn.textContent = doneLabel || 'Copied ✓';
      setTimeout(() => {
        btn.textContent = original;
      }, 1500);
    };
    if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      navigator.clipboard.writeText(text).then(finish, () => {
        fallbackCopy(text);
        finish();
      });
    } else {
      fallbackCopy(text);
      finish();
    }
  }

  function buildSafeReceipt(result) {
    // Explicitly strip reverseMap so downloaded JSON receipts never contain raw secrets!
    return {
      format: 't184-decontamination-receipt',
      version: Tool.version,
      generatedAt: new Date().toISOString(),
      source: activeSourceName,
      case: result.case,
      summary: result.summary,
      metrics: result.metrics,
      stats: result.stats,
      pseudonymMap: result.pseudonymMap,
      findings: result.findings,
      filesScanned: (result.filesScanned || []).map((f) => ({
        name: f.name,
        uri: f.uri,
        format: f.format,
        lines: f.lines,
        findingsCount: f.findingsCount,
      })),
    };
  }

  function updateEditorMeta() {
    const val = textarea.value;
    const lines = val ? val.split(/\r?\n/).length : 0;
    linePill.textContent = lines + ' line' + (lines === 1 ? '' : 's');

    if (activeBundleFiles && activeBundleFiles.length) {
      formatPill.textContent = 'ZIP / Multi-File Bundle';
      bundlePill.hidden = false;
      bundlePill.textContent = activeBundleFiles.length + ' file' + (activeBundleFiles.length === 1 ? '' : 's') + ' armed';
      return;
    }

    bundlePill.hidden = true;
    const trimmed = val.trim();
    if (!trimmed) {
      formatPill.textContent = 'Empty';
      return;
    }
    if (trimmed.startsWith('{')) {
      try {
        const parsed = JSON.parse(trimmed);
        if (parsed && parsed.log && Array.isArray(parsed.log.entries)) {
          formatPill.textContent = 'Chrome .har Capture';
          return;
        }
      } catch (_) {}
      const nonEmpty = trimmed.split(/\r?\n/).filter((l) => l.trim());
      if (nonEmpty.length >= 2 && nonEmpty[0].trim().endsWith('}')) {
        formatPill.textContent = 'Structured .jsonl';
        return;
      }
      formatPill.textContent = 'JSON Log';
      return;
    }
    if (/^[A-Z0-9_]{2,}=/m.test(trimmed) && !/^\d{4}-\d{2}-\d{2}T/m.test(trimmed)) {
      formatPill.textContent = '.env / Key-Value';
      return;
    }
    formatPill.textContent = 'Plaintext .log';
  }

  function renderPresetBar() {
    presetBar.replaceChildren();
    for (const preset of spec.presets) {
      const btn = el('button', 'preset-btn' + (activePresetId === preset.id ? ' is-active' : ''), preset.label);
      btn.type = 'button';
      btn.addEventListener('click', () => {
        activePresetId = preset.id;
        activeSourceName = preset.filename || 'incident.log';
        activeBundleFiles = null;
        textarea.value = preset.input;
        updateEditorMeta();
        renderPresetBar();
        runRedaction('sample_run');
      });
      presetBar.appendChild(btn);
    }

    const fileInput = document.createElement('input');
    fileInput.type = 'file';
    fileInput.accept = '.log,.jsonl,.har,.env,.txt,.zip';
    fileInput.multiple = true;
    fileInput.className = 'hidden-file-input';
    fileInput.addEventListener('change', () => {
      if (fileInput.files && fileInput.files.length) {
        ingestFileList(Array.from(fileInput.files));
      }
      fileInput.value = '';
    });

    const uploadBtn = el('button', 'file-trigger', 'Import .log / .har / .jsonl / .zip ↑');
    uploadBtn.type = 'button';
    uploadBtn.addEventListener('click', () => fileInput.click());
    presetBar.append(uploadBtn, fileInput);
  }

  async function ingestFileList(fileList) {
    if (!fileList || !fileList.length) return;
    const t0 = performance.now();
    activePresetId = null;
    renderPresetBar();

    const totalSize = fileList.reduce((acc, f) => acc + (f.size || 0), 0);
    setStatus('Reading local artifact(s) inside browser RAM…', 'neutral');

    try {
      const hasZip = fileList.some((f) => String(f.name || '').toLowerCase().endsWith('.zip'));
      if (hasZip || fileList.length > 1) {
        const prepared = [];
        const previewChunks = [];

        for (const file of fileList) {
          const buf = new Uint8Array(await file.arrayBuffer());
          const lower = String(file.name || '').toLowerCase();
          if (lower.endsWith('.zip')) {
            const entries = await Tool.extractZipEntries(buf);
            if (!entries.length) {
              throw new Error('ZIP "' + file.name + '" contained no readable text/log/HAR files.');
            }
            for (const ze of entries) {
              previewChunks.push('===== ZIP ENTRY: ' + file.name + '#' + ze.name + ' =====\n' + ze.text);
            }
            prepared.push({ name: file.name, bytes: buf });
          } else {
            const txt = new TextDecoder('utf-8').decode(buf);
            previewChunks.push('===== FILE: ' + file.name + ' =====\n' + txt);
            prepared.push({ name: file.name, text: txt });
          }
        }

        activeBundleFiles = prepared;
        activeSourceName = fileList.length === 1 ? fileList[0].name : fileList[0].name + ' (+' + (fileList.length - 1) + ')';
        textarea.value = previewChunks.join('\n\n');
        updateEditorMeta();
        await runBundleRedaction('real_drop', totalSize, t0);
      } else {
        const single = fileList[0];
        const txt = await single.text();
        activeBundleFiles = null;
        activeSourceName = single.name || 'incident.log';
        textarea.value = txt;
        updateEditorMeta();
        runRedaction('real_drop', single.size || txt.length);
      }
    } catch (err) {
      setStatus('Ingest error: ' + (err && err.message ? err.message : String(err)), 'bad');
      emitTelemetry('real_drop', sizeBucket(totalSize), 'parse_err', durBucket(performance.now() - t0));
    }
  }

  function renderResults(result) {
    resultStage.replaceChildren();
    const gate = result.case && result.case.gate ? result.case.gate : 'Review';
    const bannerClass = gate === 'Blocked' ? 'gate-blocked' : gate === 'Ready' ? 'gate-ready' : 'gate-warn';

    // 1. Result Banner + Export Controls
    const banner = el('div', 'result-banner ' + bannerClass);
    const copy = el('div', 'banner-copy');
    const headingText =
      result.stats && result.stats.totalHits > 0
        ? result.stats.totalHits + ' Secret/PII Leak' + (result.stats.totalHits === 1 ? '' : 's') + ' Neutralized (' + result.pseudonymMap.length + ' Correlated)'
        : 'Clean Stream Verified — Zero Leaks Detected';
    copy.append(
      el('p', 'eyebrow', 'CASE-T184 · ' + gate.toUpperCase() + ' · ' + activeSourceName),
      el('h2', null, headingText),
      el('p', null, result.summary),
    );

    const exportsBar = el('div', 'export-bar');
    const sarifBtn = el('button', 'btn btn-amber', 'Export SARIF 2.1.0 ↓');
    sarifBtn.type = 'button';
    sarifBtn.addEventListener('click', () => {
      const sarif = Tool.toSarif(result, activeSourceName);
      downloadBlob('t184-log-redactor.sarif.json', JSON.stringify(sarif, null, 2), 'application/sarif+json');
      emitTelemetry('export_sarif', 'na', result.findings.length ? 'findings' : 'clean', 'fast');
    });

    const mdBtn = el('button', 'btn btn-teal', 'Copy PR Markdown');
    mdBtn.type = 'button';
    mdBtn.addEventListener('click', () => {
      copyText(Tool.toMarkdown(result, activeSourceName), mdBtn, 'Copied MD ✓');
      emitTelemetry('export_md', 'na', result.findings.length ? 'findings' : 'clean', 'fast');
    });

    const jsonBtn = el('button', 'btn btn-quiet', 'Export JSON Receipt ↓');
    jsonBtn.type = 'button';
    jsonBtn.addEventListener('click', () => {
      downloadBlob('t184-redaction-receipt.json', JSON.stringify(buildSafeReceipt(result), null, 2), 'application/json');
    });

    exportsBar.append(sarifBtn, mdBtn, jsonBtn);
    banner.append(copy, exportsBar);
    resultStage.appendChild(banner);

    // 2. KPI Metrics Strip
    const metricsGrid = el('div', 'metrics-grid');
    for (const m of result.metrics || []) {
      const card = el('div', 'metric-card');
      const toneClass = m.tone === 'bad' ? ' tone-bad' : m.tone === 'good' ? ' tone-good' : m.tone === 'warn' ? ' tone-warn' : '';
      card.append(el('span', 'metric-label', m.label), el('strong', 'metric-val' + toneClass, m.value));
      metricsGrid.appendChild(card);
    }
    resultStage.appendChild(metricsGrid);

    // 3. Scrubbed Output Panel (LLM-Safe)
    const scrubPanel = el('section', 'panel-block panel-block-scrubbed');
    const sHead = el('div', 'panel-head');
    const sTitle = el('h3', null, 'Decontaminated Output (LLM-Safe · ' + (result.format || 'log').toUpperCase() + ')');
    const sActions = el('div', 'export-bar');

    let activeScrubbedText = result.artifact || '';
    let activeDownloadName = result.suggestedFilename || 'incident.scrubbed.log';
    const preEl = el('pre', 'code-block', activeScrubbedText);

    const copyScrubBtn = el('button', 'btn btn-teal', 'Copy Scrubbed Output (LLM-Safe)');
    copyScrubBtn.type = 'button';
    copyScrubBtn.addEventListener('click', () => {
      copyText(activeScrubbedText, copyScrubBtn, 'Copied LLM-Safe Output ✓');
      emitTelemetry('copy_scrubbed', sizeBucket(activeScrubbedText.length), result.findings.length ? 'findings' : 'clean', 'fast');
    });

    const dlScrubBtn = el('button', 'btn btn-amber', 'Download Scrubbed File ↓');
    dlScrubBtn.type = 'button';
    dlScrubBtn.addEventListener('click', () => {
      const mime = result.format === 'har' ? 'application/json;charset=utf-8' : 'text/plain;charset=utf-8';
      downloadBlob(activeDownloadName, activeScrubbedText, mime);
      emitTelemetry('download_scrubbed', sizeBucket(activeScrubbedText.length), result.findings.length ? 'findings' : 'clean', 'fast');
    });

    sActions.append(copyScrubBtn, dlScrubBtn);
    sHead.append(sTitle, sActions);
    scrubPanel.appendChild(sHead);

    if (Array.isArray(result.filesScanned) && result.filesScanned.length > 1) {
      const tabBar = el('div', 'file-tabs');
      const tabs = [
        { label: 'All Files Combined (' + result.filesScanned.length + ')', text: result.artifact, filename: result.suggestedFilename },
        ...result.filesScanned.map((f) => ({
          label: f.name + ' (' + f.findingsCount + ')',
          text: f.scrubbedText,
          filename: f.name.replace(/(\.[^.]+)$/, '.scrubbed$1'),
        })),
      ];
      tabs.forEach((tab, idx) => {
        const tBtn = el('button', 'file-tab' + (idx === 0 ? ' is-active' : ''), tab.label);
        tBtn.type = 'button';
        tBtn.addEventListener('click', () => {
          for (const sib of tabBar.querySelectorAll('.file-tab')) sib.classList.remove('is-active');
          tBtn.classList.add('is-active');
          activeScrubbedText = tab.text;
          activeDownloadName = tab.filename;
          preEl.textContent = activeScrubbedText;
        });
        tabBar.appendChild(tBtn);
      });
      scrubPanel.appendChild(tabBar);
    }

    scrubPanel.appendChild(preEl);
    resultStage.appendChild(scrubPanel);

    // 4. Pseudonym Correlation Ledger
    const ledgerPanel = el('section', 'panel-block');
    const lHead = el('div', 'panel-head');
    lHead.append(
      el('h3', null, 'Pseudonym Correlation Ledger'),
      el('span', 'meta-pill', result.pseudonymMap.length + ' unique token' + (result.pseudonymMap.length === 1 ? '' : 's')),
    );
    if (!result.pseudonymMap.length) {
      ledgerPanel.append(lHead, el('p', 'finding-detail', 'No secrets or PII required pseudonymization. Original log lines are preserved verbatim.'));
    } else {
      const scrollWrap = el('div', 'table-scroll');
      const table = el('table', 'ledger-table');
      const thead = document.createElement('thead');
      const headRow = document.createElement('tr');
      for (const col of ['Placeholder', 'Category', 'Rule', 'Hits', 'Masked Preview', 'First Seen']) {
        headRow.appendChild(el('th', null, col));
      }
      thead.appendChild(headRow);
      const tbody = document.createElement('tbody');
      for (const item of result.pseudonymMap) {
        const tr = document.createElement('tr');
        const tdPh = document.createElement('td');
        tdPh.appendChild(el('span', 'placeholder-pill', item.placeholder));
        const tdCat = el('td', null, item.category);
        const tdRule = document.createElement('td');
        tdRule.appendChild(el('span', 'rule-tag', item.ruleId));
        const tdHits = document.createElement('td');
        tdHits.appendChild(el('span', 'hits-badge', String(item.hits) + '×'));
        const tdPrev = document.createElement('td');
        tdPrev.appendChild(el('code', 'preview-code', item.maskedPreview));
        const tdLoc = document.createElement('td');
        tdLoc.appendChild(el('span', 'line-tag', (item.firstUri || activeSourceName) + ':' + (item.firstLine || 1)));
        tr.append(tdPh, tdCat, tdRule, tdHits, tdPrev, tdLoc);
        tbody.appendChild(tr);
      }
      table.append(thead, tbody);
      scrollWrap.appendChild(table);
      ledgerPanel.append(lHead, scrollWrap);
    }
    resultStage.appendChild(ledgerPanel);

    // 5. Local Re-Hydration Drawer (RAM-Only, collapsed by default)
    const drawer = el('details', 'rehydrate-drawer');
    const summaryEl = el('summary', 'rehydrate-summary');
    summaryEl.append(
      el('span', null, 'Local Re-Hydration Drawer — Restore LLM Reply Placeholders'),
      el('span', 'ram-pill', 'RAM-Only · Clears on Tab Close'),
    );
    const drawerBody = el('div', 'rehydrate-body');
    drawerBody.appendChild(
      el(
        'p',
        'rehydrate-note',
        'Paste an AI assistant reply containing correlated placeholders (e.g. <IPV4_01>, <JWT_01>, <EMAIL_01>) to restore the original values strictly inside this browser tab\'s RAM. The reverse map is never saved to disk or transmitted.',
      ),
    );
    const rehydrateInput = el('textarea', 'rehydrate-textarea');
    rehydrateInput.rows = 5;
    rehydrateInput.spellcheck = false;
    rehydrateInput.placeholder = 'Paste LLM response here, e.g.: Client <IPV4_01> retried checkout after <DB_URI_01> timed out for <EMAIL_01>...';
    rehydrateInput.setAttribute('aria-label', 'LLM reply with placeholders to restore locally');

    const rActions = el('div', 'rehydrate-actions');
    const restoreBtn = el('button', 'btn btn-amber', 'Restore Original Values Locally');
    restoreBtn.type = 'button';

    const draftReplyBtn = el('button', 'btn btn-quiet', 'Insert Example LLM Reply');
    draftReplyBtn.type = 'button';

    const copyRestoredBtn = el('button', 'btn btn-teal', 'Copy Restored Text');
    copyRestoredBtn.type = 'button';
    copyRestoredBtn.hidden = true;

    const restoredPre = el('pre', 'code-block restored-block');
    restoredPre.hidden = true;

    draftReplyBtn.addEventListener('click', () => {
      const phs = (result.pseudonymMap || []).slice(0, 4).map((p) => p.placeholder);
      if (!phs.length) {
        rehydrateInput.value = 'No placeholders were generated for this clean input.';
        return;
      }
      rehydrateInput.value =
        'Root-Cause Summary from LLM:\n' +
        '- Correlated incident trace around ' + phs.join(', ') + '.\n' +
        '- Rotate leaked credentials immediately and block abusive retries from ' + phs[0] + '.';
    });

    restoreBtn.addEventListener('click', () => {
      const txt = rehydrateInput.value;
      if (!txt.trim()) {
        setStatus('Paste an LLM reply into the Local Re-Hydration Drawer first.', 'warn');
        return;
      }
      const restored = Tool.dePseudonymize(txt, result.reverseMap || {});
      restoredPre.textContent = restored;
      restoredPre.hidden = false;
      copyRestoredBtn.hidden = false;
      setStatus('Restored original values strictly in local RAM.', 'good');
      emitTelemetry('rehydrate_local', sizeBucket(txt.length), 'na', 'fast');
    });

    copyRestoredBtn.addEventListener('click', () => {
      copyText(restoredPre.textContent || '', copyRestoredBtn, 'Copied Restored ✓');
    });

    rActions.append(restoreBtn, draftReplyBtn, copyRestoredBtn);
    drawerBody.append(rehydrateInput, rActions, restoredPre);
    drawer.append(summaryEl, drawerBody);
    resultStage.appendChild(drawer);

    // 6. Findings Ledger
    const findPanel = el('section', 'panel-block');
    const fHead = el('div', 'panel-head');
    fHead.append(
      el('h3', null, 'Diagnostic Findings Ledger'),
      el('span', 'meta-pill', result.findings.length + ' finding' + (result.findings.length === 1 ? '' : 's')),
    );
    const list = el('div', 'finding-list');
    if (!result.findings.length) {
      list.appendChild(
        el(
          'p',
          'finding-detail',
          'Zero leaked API keys, JWTs, cookies, PEM blocks, DB URIs, Luhn-valid cards, SSNs, emails, phones, or client IPs detected.',
        ),
      );
    } else {
      for (const f of result.findings) {
        const card = el('article', 'finding-card sev-' + f.severity);
        const top = el('div', 'finding-top');
        top.append(
          el('span', 'sev-tag is-' + f.severity, f.severity.toUpperCase()),
          el('span', 'rule-tag', f.ruleId || 'LOG-RED'),
          el('span', 'line-tag', (f.uri || activeSourceName) + ':' + (f.startLine || 1)),
          el('span', 'placeholder-pill', f.placeholder || '<REDACTED>'),
        );
        card.append(top, el('h4', 'finding-title', f.title), el('p', 'finding-detail', f.detail));
        if (f.fixPatch) {
          card.appendChild(el('div', 'fix-patch', f.fixPatch));
        }
        list.appendChild(card);
      }
    }
    findPanel.append(fHead, list);
    resultStage.appendChild(findPanel);

    // 7. Use in CI & Coding Agents Drawer
    const ciPanel = el('section', 'panel-block');
    const ciHead = el('div', 'panel-head');
    ciHead.append(
      el('h3', null, 'Use in CI & Coding Agents (CLI · MCP · GitHub Action)'),
      el('span', 'meta-pill', 'Zero-Dep Node 20+'),
    );
    const snippets = [
      {
        title: 'Local CLI + SARIF 2.1.0',
        code: 'node scripts/run-tool-cli.mjs T184 ./support-bundle.zip --sarif > t184.sarif',
      },
      {
        title: 'Local MCP Server (Coding Agent)',
        code: '{\n  "mcpServers": {\n    "navigatorslab-500": {\n      "command": "node",\n      "args": ["./scripts/mcp-server.mjs"]\n    }\n  }\n}',
      },
      {
        title: 'GitHub Action Log Leak Gate',
        code: '- run: node scripts/run-tool-cli.mjs T184 ./logs/app.jsonl --sarif > t184.sarif\n- uses: github/codeql-action/upload-sarif@v3\n  with:\n    sarif_file: t184.sarif',
      },
    ];
    const sGrid = el('div', 'snippet-grid');
    for (const s of snippets) {
      const card = el('div', 'snippet-card');
      const snHead = el('div', 'snippet-head');
      const cBtn = el('button', 'btn btn-quiet', 'Copy');
      cBtn.type = 'button';
      cBtn.addEventListener('click', () => {
        copyText(s.code, cBtn, 'Copied ✓');
        emitTelemetry('copy_ci', 'na', 'na', 'fast');
      });
      snHead.append(el('strong', null, s.title), cBtn);
      card.append(snHead, el('pre', null, s.code));
      sGrid.appendChild(card);
    }
    ciPanel.append(ciHead, sGrid);
    resultStage.appendChild(ciPanel);
  }

  function runRedaction(eventType, rawByteSize) {
    const t0 = performance.now();
    try {
      const res = Tool.run(textarea.value, {
        sourceUri: activeSourceName,
        scrubLoopback: Boolean(scrubLoopbackCheckbox && scrubLoopbackCheckbox.checked),
      });
      const elapsed = performance.now() - t0;
      lastResult = res;
      renderResults(res);
      const tone = res.case.gate === 'Blocked' ? 'bad' : res.case.gate === 'Ready' ? 'good' : 'warn';
      setStatus(
        res.case.gate +
          ' · ' +
          res.stats.totalHits +
          ' leak(s) mapped into ' +
          res.pseudonymMap.length +
          ' placeholder(s) in ' +
          Math.max(1, Math.round(elapsed)) +
          'ms · 0 B egress',
        tone,
      );
      emitTelemetry(
        eventType || 'sample_run',
        sizeBucket(rawByteSize || textarea.value.length),
        res.findings.length ? 'findings' : 'clean',
        durBucket(elapsed),
      );
    } catch (err) {
      const elapsed = performance.now() - t0;
      setStatus('Redaction error: ' + (err && err.message ? err.message : String(err)), 'bad');
      emitTelemetry(eventType || 'sample_run', sizeBucket(rawByteSize || textarea.value.length), 'parse_err', durBucket(elapsed));
    }
  }

  async function runBundleRedaction(eventType, rawByteSize, startMs) {
    const t0 = startMs || performance.now();
    try {
      const analysis = await Tool.analyzeArtifact(activeBundleFiles, {
        sourceUri: activeSourceName,
        scrubLoopback: Boolean(scrubLoopbackCheckbox && scrubLoopbackCheckbox.checked),
      });
      const res = analysis.legacyResult;
      const elapsed = performance.now() - t0;
      lastResult = res;
      renderResults(res);
      const tone = res.case.gate === 'Blocked' ? 'bad' : res.case.gate === 'Ready' ? 'good' : 'warn';
      setStatus(
        res.case.gate +
          ' · Bundle (' +
          res.filesScanned.length +
          ' files): ' +
          res.stats.totalHits +
          ' leak(s) correlated across ' +
          res.pseudonymMap.length +
          ' placeholder(s) in ' +
          Math.max(1, Math.round(elapsed)) +
          'ms · 0 B egress',
        tone,
      );
      emitTelemetry(
        eventType || 'real_drop',
        sizeBucket(rawByteSize || textarea.value.length),
        res.findings.length ? 'findings' : 'clean',
        durBucket(elapsed),
      );
    } catch (err) {
      const elapsed = performance.now() - t0;
      setStatus('Bundle error: ' + (err && err.message ? err.message : String(err)), 'bad');
      emitTelemetry(eventType || 'real_drop', sizeBucket(rawByteSize || textarea.value.length), 'parse_err', durBucket(elapsed));
    }
  }

  textarea.addEventListener('input', () => {
    activeBundleFiles = null;
    updateEditorMeta();
  });

  textarea.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === 'Enter') {
      e.preventDefault();
      if (activeBundleFiles && activeBundleFiles.length) {
        runBundleRedaction('real_drop', textarea.value.length);
      } else {
        runRedaction('real_drop', textarea.value.length);
      }
    }
  });

  scrubLoopbackCheckbox.addEventListener('change', () => {
    if (activeBundleFiles && activeBundleFiles.length) {
      runBundleRedaction('real_drop', textarea.value.length);
    } else if (textarea.value.trim()) {
      runRedaction(activePresetId ? 'sample_run' : 'real_drop', textarea.value.length);
    }
  });

  runBtn.addEventListener('click', () => {
    if (activeBundleFiles && activeBundleFiles.length) {
      runBundleRedaction('real_drop', textarea.value.length);
    } else {
      runRedaction(activePresetId ? 'sample_run' : 'real_drop', textarea.value.length);
    }
  });

  loadSampleBtn.addEventListener('click', () => {
    activePresetId = spec.presets[0].id;
    activeSourceName = spec.presets[0].filename || 'checkout-incident.log';
    activeBundleFiles = null;
    textarea.value = spec.presets[0].input;
    updateEditorMeta();
    renderPresetBar();
    runRedaction('sample_run');
  });

  downloadFixtureBtn.addEventListener('click', () => {
    const preset = spec.presets.find((p) => p.id === activePresetId) || spec.presets[0];
    downloadBlob(preset.filename || 'checkout-incident.log', preset.input, 'text/plain;charset=utf-8');
    emitTelemetry('fixture_dl', 'xs', 'na', 'fast');
  });

  clearBtn.addEventListener('click', () => {
    activePresetId = null;
    activeBundleFiles = null;
    activeSourceName = 'incident.log';
    textarea.value = '';
    lastResult = null;
    updateEditorMeta();
    renderPresetBar();
    resultStage.replaceChildren();
    setStatus('Airlock cleared. Paste or drop .log, .jsonl, .har, .env, or .zip files.', 'neutral');
  });

  deck.addEventListener('dragover', (e) => {
    e.preventDefault();
    deck.classList.add('is-dragover');
  });
  deck.addEventListener('dragleave', () => deck.classList.remove('is-dragover'));
  deck.addEventListener('drop', (e) => {
    e.preventDefault();
    deck.classList.remove('is-dragover');
    if (e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files.length) {
      ingestFileList(Array.from(e.dataTransfer.files));
    }
  });

  // Initial seed
  emitTelemetry('view', 'na', 'na', 'fast');
  textarea.value = spec.presets[0].input;
  updateEditorMeta();
  renderPresetBar();
  runRedaction('sample_run');
})();
