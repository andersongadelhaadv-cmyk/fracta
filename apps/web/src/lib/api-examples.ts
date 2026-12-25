/** Exemplos da página /docs/api. Copiados tal como estão: teste antes de mudar. */
export const CURL = `curl -s https://fracta.pro/api/v1/scan \\
  -H 'content-type: application/json' \\
  -d '{"url":"https://example.com"}'`

export const JS = `const res = await fetch('https://fracta.pro/api/v1/scan', {
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify({ url: 'https://example.com' }),
})
const data = await res.json().catch(() => null) // erro de rede ou CDN pode não ser JSON
if (!res.ok) throw new Error(data?.error?.code ?? \`HTTP \${res.status}\`)

console.log(data.verdict, data.grade, data.score)
for (const f of data.findings) console.log(f.severity, f.title)`

export const ACTIONS = `name: fracta
on:
  schedule: [{ cron: '23 9 * * 1' }] # toda segunda
  workflow_dispatch:
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - name: Nota mínima 75
        run: |
          curl -sS --fail-with-body --max-time 40 --retry 2 --retry-max-time 60 \\
            https://fracta.pro/api/v1/scan \\
            -H 'content-type: application/json' \\
            -d '{"url":"https://seusite.com.br"}' -o fracta.json \\
            || { cat fracta.json; exit 1; }
          jq -r '"\\(.verdict) \\(.grade) \\(.score) \\(.reportUrl)"' fracta.json
          jq -e '.score != null and .score >= 75' fracta.json`

export const RESPONSE = `{
  "id": "374d876c-…",
  "url": "https://example.com/",
  "finalUrl": null,
  "verdict": "ok",
  "grade": "E",
  "score": 38,
  "checks": [{ "name": "security-headers", "status": "ok" }],
  "findings": [
    {
      "id": "9f2c…",
      "severity": "high",
      "title": "…",
      "description": "…",
      "recommendation": "…",
      "evidence": "…",
      "references": ["https://…"]
    }
  ],
  "scannedAt": "2026-12-25T18:00:00.000Z",
  "engine": "2026-12-24",
  "reportUrl": "https://fracta.pro/r/374d876c-…",
  "cached": false
}`
