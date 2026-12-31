# Fracta

**Free, open source security and privacy scanner for websites and SaaS.** Point it at a URL and get an A–F grade, every finding, and how to fix it. No account and no API key. Detection is rule-based: no AI decides your grade.

[![CI](https://github.com/andersongadelhaadv-cmyk/fracta/actions/workflows/ci.yml/badge.svg)](https://github.com/andersongadelhaadv-cmyk/fracta/actions/workflows/ci.yml)
[![npm](https://img.shields.io/npm/v/fractascan)](https://www.npmjs.com/package/fractascan)
[![MIT](https://img.shields.io/badge/license-MIT-blue)](./LICENSE)

```bash
npx fractascan url https://example.com
```

![Terminal output of fractascan for example.com: grade E, 33 out of 100, with findings and fixes](docs/assets/fractascan-url.png)

Needs Node 20+. The URL scan is read-only: a few GET requests, three of them with a foreign `Origin` header to test CORS, plus DNS lookups. Finding texts are in Portuguese for now; JSON field names and severities are in English.

## Pick your way in

| You want to… | Use |
| --- | --- |
| Check a site right now | [fracta.pro](https://fracta.pro) in the browser, or `npx fractascan url` |
| Call it from code | [Free HTTP API](#http-api), no key |
| Ask your AI editor to check your work | [MCP server](#mcp-claude-code-cursor) |
| Watch a deployed site in CI | [GitHub Actions](#github-actions) |
| Test login, tenant isolation and your repository | [Full audit](#full-audit-staging-and-repository) |

## What the URL scan checks

- **Security headers:** HSTS, CSP (including policies that look strict but are not), framing, MIME sniffing, referrer, permissions.
- **CORS:** whether the site trusts any origin that asks.
- **HTTPS:** certificate problems and missing HTTP → HTTPS redirect.
- **Cookies:** missing `Secure`, `HttpOnly` and `SameSite`.
- **Version leaks:** `Server` and `X-Powered-By` headers.
- **Email spoofing:** SPF, DMARC and DKIM records.
- **Privacy:** whether a privacy policy is linked, and what it leaves out under LGPD, the Brazilian data protection law.

**What a grade does not mean.** An A is not a pentest and not legal advice. The scan sees only what is public. If the site is down, blocks the scan with a bot challenge or answers with a server error, you get `inconclusive`, never a pass. Checks that could not run are listed.

## GitHub Actions

```yaml
name: fracta
on:
  workflow_dispatch:
  schedule: [{ cron: '23 9 * * 1' }]
permissions: {}
jobs:
  scan:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: npx -y fractascan@0.5 url https://your-site.com --fail-on critical,high
```

The command exits `1` when a finding matches `--fail-on` (default `critical,high`) or when the result is inconclusive. Low-confidence findings warn but do not fail. Add `--json` to read the result from a script. It only reaches public addresses; for `localhost` or an internal staging host, use the full audit.

## HTTP API

```bash
curl -s https://fracta.pro/api/v1/scan \
  -H 'content-type: application/json' \
  -d '{"url":"https://example.com"}'
```

10 scans every 10 minutes per IP. CORS is open. [Docs](https://fracta.pro/docs/api) (in Portuguese) · [OpenAPI](https://fracta.pro/openapi.json)

## MCP (Claude Code, Cursor)

```json
{
  "mcpServers": {
    "fracta": { "command": "npx", "args": ["-y", "fractascan-mcp"] }
  }
}
```

Then ask your editor:

- *"scan https://example.com"* → `passive_scan`
- *"audit this repository"* → `scan_repo`: dependencies, secrets, code patterns, personal data, docs
- a full scan of a target in `targets.yaml` → `scan_target`

On Windows, see [fracta.pro/mcp](https://fracta.pro/mcp).

## Full audit: staging and repository

The full audit covers broken authentication, IDOR, tenant isolation, race conditions, Stripe webhooks, vulnerable dependencies, leaked secrets, code patterns and infrastructure posture. Each check runs only when the target provides what it needs.

> ⚠️ **Never run it against production with real customer data.** It logs in,
> enumerates IDs and hammers login endpoints. Use a staging environment you own.

```bash
npx fractascan init ./targets.yaml   # commented config with a sample target, meu-saas
npx fractascan scan --config ./targets.yaml --target meu-saas
```

The sample config limits the run to four agents. Delete its `agents:` list to run everything the target supports, and set `repoPath` to include your repository. Set `STRIPE_WEBHOOK_SECRET` to also test webhook replay.

Two more commands open the page in a real browser (they need `playwright-core` and Chrome):

```bash
npx fractascan verify https://your-site.com       # trackers that fire before consent
npx fractascan verify-csp https://your-site.com   # scripts your CSP actually covers
```

Reports land in `./fracta-reports/<slug>-<timestamp>-<run>.md`, `.json` and `.sarif`,
readable only by their owner (mode `0600`), because evidence can carry sensitive data.
The JSON is the persisted `AuditReport`.

`scan` exits `0` only when the verdict is `passed`. It exits `1` on `failed` and on
`inconclusive`: target unreachable, a check that crashed, or no check that ran to the
end. An unknown agent name in `agents:` or an unknown severity is a configuration
error, never a silent pass; upper/lower case does not matter.

### Scan flags

| Flag           | Default               | What it does                                              |
| -------------- | --------------------- | -------------------------------------------------------- |
| `-t, --target` | *(required)*          | Target name from `targets.yaml`. One SaaS per run.       |
| `-c, --config` | `./configs/targets.yaml` | Path to the targets file.                             |
| `-d, --depth`  | `full`                | `quick` \| `full` \| `paranoid`.                         |
| `-o, --output` | `./fracta-reports`    | Report output directory.                                 |
| `--state`      | `./fracta-state.db`   | SQLite file holding cross-run regression state. |
| `--no-state`   | off                   | Disable cross-run state (no regression tracking; suppressions still apply). |
| `--llm`        | off                   | Opt in to the LLM edge. Sends masked findings to Anthropic. |
| `--fail-on`    | `critical,high`       | Severities that cause `exit(1)`. Unknown or empty is an error. |
| `--docs-path`  | `./`                  | Repository path for the docs audit.                      |
| `-v, --verbose`| off                   | Verbose output.                                          |

The LLM edge activates only when you pass `--llm` **and** `ANTHROPIC_API_KEY` is
set (model overridable via `FRACTA_LLM_MODEL`, default
`claude-opus-4-8`). Repository-based agents activate per target by the optional
`repoPath`, `infra`, and `frontend` fields in `targets.yaml`; absent input means
those checks are reported as `skipped`, never as "safe".

## How it decides

- **Deterministic.** Rules find problems. The optional `--llm` step only orders findings and drafts fixes; it is off by default and never changes a severity.
- **Honest about gaps.** A check that crashed is an `error`, one that lacked input is `skipped`. Neither counts as safe.
- **Read-only on your repository.** Fixes are suggested, never applied.
- **Stable finding ids.** A problem that comes back is flagged as a regression, and a reviewed false positive can be suppressed.
- **Measured in the open.** [`bench/report/report.md`](bench/report/report.md) shows the repository benchmark and lists every miss. On 30 planted problems it found 30% (July 2026, dependency checks skipped), so use the repository audit alongside other tools, not instead of them. The URL checks have their own [labeled cases](packages/web-scan/BENCHMARK.md), which guard against regressions and are not an accuracy estimate.

<details>
<summary><b>Architecture</b></summary>

```
┌──────────┐   ┌─────────────────────────────────┐   ┌──────────────┐
│  CLI /   │──▶│        FractaOrchestrator       │──▶│  @fracta/    │
│  MCP     │   │  preflight health → isolated    │   │   reporter   │
└──────────┘   │  checks → AuditReport           │   └──────────────┘
               └───┬─────────────────────┬───────┘
        @fracta/store │ status/regression │ scope        @fracta/llm
     (node:sqlite,    ▼                   ▼          (edge: prioritize +
      cross-run)  ┌───────────────────────────────┐   draft gated fixes,
                  │  Registered SecurityAgents    │   optional, never
                  ├───────────────────────────────┤   touches detection)
       DAST (url) │  • agent-auth     │ broken auth, alg:none, brute force
                  │  • agent-headers  │ HSTS, CSP, CORS, X-Frame-Options
                  │  • agent-idor     │ BOLA, ID enumeration
                  │  • agent-tenant   │ multi-tenancy isolation, admin routes
                  │  • agent-race     │ race conditions, login timing
                  │  • agent-stripe   │ webhook signature, replay, unsigned POST
        repo/SAST │  • agent-dependencies │ npm audit (read-only)
        (repoPath)│  • agent-secrets  │ gitleaks history, sanitized
                  │  • agent-stack    │ deterministic SAST + frontend checks
                  │  • agent-infra    │ read-only SSH/Docker/port posture
                  │  • agent-compliance │ LGPD sensitive-data heuristics
                  │  • agent-docs     │ stale docs, legacy files, TODOs
        skills    │  • skill-nestjs   │ Swagger exposure, health leaks
                  │  • skill-prisma   │ Studio exposure, P-code error leakage
                  │  • skill-supabase │ REST enumeration, public Storage buckets
                  └───────────────────────────────┘
```

Every agent implements one interface (`SecurityAgent` in `@fracta/core`) and
returns a uniform `Finding[]`. The orchestrator first runs a **target health
preflight** (repo reachable? staging responding? VPS reachable?) — aborting only
when a mandatory `repoPath` is inaccessible, and marking dependent checks
`skipped` otherwise. It then runs each agent inside `runCheckIsolated()` (timeout
+ try/catch → a `CheckResult` of `ok | error | skipped`), so one failing check
never derails the others. The `@fracta/store` layer applies cross-run status
(open / regression / suppressed) before the report is assembled, sorted by
severity, and graded `passed/failed/inconclusive` from the `failOn` list. A finding is
marked resolved only when the agent that produced it finished `ok` in the current run,
so a partial scan never creates false regressions.

</details>

<details>
<summary><b>Packages</b></summary>

| Package                     | Purpose                                         |
| --------------------------- | ----------------------------------------------- |
| `@fracta/core`              | Types, contract, HTTP client, orchestrator, health preflight |
| `@fracta/store`             | `node:sqlite` finding history — regression & suppression between runs |
| `@fracta/llm`               | LLM edge — prioritizes findings + drafts gated fixes (optional) |
| `@fracta/agent-auth`        | Broken authentication, malformed JWTs, rate-limit |
| `@fracta/agent-headers`     | Security headers + CORS misconfiguration        |
| `@fracta/agent-idor`        | Object-level authorization + ID enumeration     |
| `@fracta/agent-tenant`      | Multi-tenancy isolation, admin route exposure, header injection |
| `@fracta/agent-race`        | Race-condition abuse, login timing attacks      |
| `@fracta/agent-stripe`      | Stripe webhook: signature, replay window, unsigned POST acceptance |
| `@fracta/agent-dependencies`| `npm audit` wrapper (deterministic, read-only; ignores the repository `.npmrc`, so package names go to your default registry) |
| `@fracta/agent-secrets`     | `gitleaks` history scan — sanitized (type + location, never the value) |
| `@fracta/agent-stack`       | Deterministic SAST for NestJS/Next/Prisma + frontend checks |
| `@fracta/agent-infra`       | Read-only VPS/Docker/SSH posture (never executes anything) |
| `@fracta/agent-compliance`  | LGPD heuristics for sensitive-data exposure     |
| `@fracta/agent-docs`        | Markdown audit (stale, legacy, duplicate H1s)   |
| `@fracta/skill-nestjs`      | NestJS-only: Swagger/OpenAPI exposure, health endpoint leaks    |
| `@fracta/skill-prisma`      | Prisma-only: Studio exposure, P-code/stack-trace error leakage  |
| `@fracta/skill-supabase`    | Supabase-only: REST table enumeration, public Storage buckets   |
| `@fracta/reporter`          | Consolidated Markdown + JSON report (JSON ≡ MD) |
| `fractascan` (npm)          | `fracta` command-line entry point               |
| `fractascan-mcp` (npm)      | MCP server exposing every scan tool             |

</details>

## Contributing

```bash
git clone https://github.com/andersongadelhaadv-cmyk/fracta.git && cd fracta
pnpm install && pnpm build && pnpm test
```

A site graded wrong is the most useful bug report: [open an issue](https://github.com/andersongadelhaadv-cmyk/fracta/issues) with the URL and what you expected. See [CONTRIBUTING.md](CONTRIBUTING.md). Found a vulnerability in Fracta itself? Follow [SECURITY.md](SECURITY.md), not a public issue.

## License

[MIT](./LICENSE) © 2026 Anderson Gadelha

Third-party licenses: [docs/third-party-licenses.md](docs/third-party-licenses.md).
