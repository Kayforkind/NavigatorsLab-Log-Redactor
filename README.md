# Log & Support-Bundle Redactor (`T184`)

> **Live on NavigatorsLab:** [https://navigatorslab.com/Log-Redactor](https://navigatorslab.com/Log-Redactor) · **GitHub Pages:** [https://kayforkind.github.io/NavigatorsLab-Log-Redactor/](https://kayforkind.github.io/NavigatorsLab-Log-Redactor/) · **Catalog:** [navigatorslab.com/#catalog](https://navigatorslab.com/#catalog)

![Log & Support-Bundle Redactor](./shot.png)

Pre-LLM air-gapped scrubber for .log, .jsonl, Chrome .har, .env, and .zip support bundles (+T219) using correlated pseudonyms (<JWT_01>, <IPV4_01>, Luhn <CARD_01>) + SARIF 2.1.0.

---

# T184 · Log & Support-Bundle Redactor *(absorbs T219 Log Leak Scan)*

Air-gapped, zero-dependency, strict-CSP (`default-src 'none'`) log, Chrome `.har`, `.jsonl`, `.env`, and `.zip` support-bundle redactor (`v3.5.0`). Deterministically scrubs secrets and PII into format-preserving correlated placeholders (`<JWT_01>`, `<IPV4_01>`, `<AWS_KEY_01>`) safe to share with LLMs or GitHub issues — plus RAM-only local re-hydration.

## Deterministic Redaction Rules (`T184 + T219`)
- **`LOG-RED-001` (`critical`):** Cloud & API keys (`sk-`, `sk-proj-`, `sk-ant-`, `AKIA`/`ASIA`, `ghp_`, `github_pat_`, `sk_live_`/`rk_live_`, `AIza`, `xox[baprs]-`, `hf_`, `glpat-`, `SG.`).
- **`LOG-RED-002` (`critical`):** JWTs (`eyJ...eyJ...`), `Authorization: Bearer` tokens, and `Cookie` / `Set-Cookie` session & CSRF tokens.
- **`LOG-RED-003` (`critical`):** PEM Private Keys (raw multiline & JSON-escaped) and passworded Database Connection URIs (`postgres://`, `mongodb+srv://`, `mysql://`, `redis://`, `amqp://`).
- **`LOG-RED-004` (`critical`):** Luhn-verified payment card numbers (13–19 digits; rejects invalid tracking IDs) & US SSNs.
- **`LOG-RED-005` (`high`):** Email addresses & E.164 / US phone numbers.
- **`LOG-RED-006` (`medium`):** Client IPv4 & IPv6 addresses (skips loopback `127.0.0.1` / `0.0.0.0` / `::1` by default, toggleable).
- **`LOG-RED-007` (`high`):** Sensitive key-value leaks (`password=`, `secret=`, `token=`, `api_key=`, `private_key=`).

## Multi-Format & Support-Bundle Support
- **Chrome `.har` mode:** Scrubs sensitive headers, `cookies[]`, `queryString` tokens, `request.url`, `postData.text`, and `response.content.text` while emitting **valid parseable scrubbed `.har` JSON**.
- **Zero-Dep `.zip` Support Bundles:** Extracts Method 0 (stored) and Method 8 (deflated via native `DecompressionStream('deflate-raw')`) text entries and scrubs all files through **one shared pseudonym dictionary** so `<IPV4_01>` and `<JWT_01>` stay correlated across `nginx.log` and `app.jsonl`.
- **RAM-Only Local Re-Hydration:** `dePseudonymize(text, reverseMap)` restores LLM replies containing placeholders locally without secrets ever leaving memory.

## Run Locally / CLI / Tests
```bash
# Run standalone unit tests
node --test test.cjs

# Run local static server (http://127.0.0.1:5283)
npm start

# Run CLI with SARIF 2.1.0 or PR Markdown output (from 500 root)
node scripts/run-tool-cli.mjs T184 --sample --sarif --no-fail
node scripts/run-tool-cli.mjs T184 ./support-bundle.zip --md --no-fail
```


## License

MIT © NavigatorsLab
