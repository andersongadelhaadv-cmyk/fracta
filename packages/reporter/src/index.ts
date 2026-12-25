import { mkdir, writeFile } from 'fs/promises'
import { join } from 'path'
import type { ScanReport, AuditReport, Finding, Severity } from '@fracta/core'
import { toSarif } from './sarif.js'
import { buildScorecard } from './scorecard.js'

export { toSarif } from './sarif.js'
export type { Sarif } from './sarif.js'
export { buildScorecard, classifyOwasp } from './scorecard.js'
export type { ScorecardRow } from './scorecard.js'

/** Type guard: relatório enriquecido (Fase 1+) traz `checks`/`resumo`. */
function isAuditReport(r: ScanReport | AuditReport): r is AuditReport {
  return Array.isArray((r as AuditReport).checks)
}

const SEVERITY_EMOJI: Record<Severity, string> = {
  critical: '🔴',
  high: '🟠',
  medium: '🟡',
  low: '🔵',
  info: '⚪',
}

export interface ReporterOptions {
  outputDir?: string
  /** Versão do Fracta gravada no SARIF (`tool.driver.version`). */
  toolVersion?: string
}

export class FractaReporter {
  private readonly outputDir: string
  private readonly toolVersion: string

  constructor(options: ReporterOptions = {}) {
    this.outputDir = options.outputDir ?? './fracta-reports'
    this.toolVersion = options.toolVersion ?? '0.0.0'
  }

  async save(report: ScanReport | AuditReport): Promise<{ mdPath: string; jsonPath: string; sarifPath: string }> {
    await mkdir(this.outputDir, { recursive: true })

    const slug = report.target.toLowerCase().replace(/[^a-z0-9]+/g, '-')
    const ts = new Date(report.startedAt)
      .toISOString()
      .replace(/[:.]/g, '-')
      .replace('T', '_')
      .substring(0, 19)

    // O runId evita que dois scans do mesmo alvo no mesmo segundo se sobrescrevam.
    const run = report.runId.replace(/[^a-zA-Z0-9]/g, '').slice(0, 8)
    const baseName = `${slug}-${ts}-${run}`
    const mdPath = join(this.outputDir, `${baseName}.md`)
    const jsonPath = join(this.outputDir, `${baseName}.json`)
    // SARIF sempre emitido → pronto pra subir no GitHub Code Scanning (control de CI).
    const sarifPath = join(this.outputDir, `${baseName}.sarif`)

    // Só o dono lê: a evidência pode trazer dado sensível do alvo.
    const priv = { encoding: 'utf-8', mode: 0o600 } as const
    await writeFile(mdPath, this.buildMarkdown(report), priv)
    await writeFile(jsonPath, JSON.stringify(report, null, 2), priv)
    await writeFile(sarifPath, JSON.stringify(toSarif(report, { toolVersion: this.toolVersion }), null, 2), priv)

    return { mdPath, jsonPath, sarifPath }
  }

  private buildMarkdown(report: ScanReport | AuditReport): string {
    const date = new Date(report.startedAt)
    const dateStr = date.toLocaleDateString('pt-BR') + ' ' + date.toLocaleTimeString('pt-BR')
    const durationSec = (report.durationMs / 1000).toFixed(1)
    const inconclusive = isAuditReport(report) && report.verdict === 'inconclusive'
    const degradados = isAuditReport(report) ? (report.resumo?.checksDegradados ?? []) : []
    const comRessalvas = report.passed && degradados.length > 0
    const status = inconclusive
      ? '⚠️ INCONCLUSIVO'
      : report.passed
        ? (comRessalvas ? '✅ PASSOU ⚠️ COM RESSALVAS' : '✅ PASSOU')
        : '❌ FALHOU'

    const severities: Severity[] = ['critical', 'high', 'medium', 'low', 'info']
    const grouped = new Map<Severity, Finding[]>()
    for (const s of severities) grouped.set(s, [])
    const ativos = report.findings.filter(f => f.status !== 'suppressed')
    const suprimidos = report.findings.filter(f => f.status === 'suppressed')
    for (const f of ativos) grouped.get(f.severity)!.push(f)

    let md = `# 🛡️ Fracta — Relatório de Segurança\n\n`

    md += `| Campo | Valor |\n|---|---|\n`
    md += `| Target | ${report.target} |\n`
    md += `| Data | ${dateStr} |\n`
    md += `| Duração | ${durationSec}s |\n`
    md += `| Run ID | \`${report.runId}\` |\n`
    md += `| Status | ${status} |\n\n`

    if (inconclusive) {
      md += this.buildInconclusiveCallout(report as AuditReport)
    } else if (comRessalvas) {
      md += `> ✅ **PASSOU — COM RESSALVAS.** ${degradados.length} verificação(ões) crítica(s) NÃO rodou(aram): `
      md += `**${degradados.join(', ')}**.\n`
      md += `> A **ausência de achado nesses checks NÃO significa "seguro"** — apenas que não foram executados `
      md += `(ex.: dependência faltando, como o gitleaks). Instale/habilite a capacidade e rode de novo.\n\n`
    }

    md += `## 📊 Resumo\n\n`
    md += `| Severidade | Quantidade |\n|---|---|\n`
    md += `| 🔴 Critical | ${report.summary.critical} |\n`
    md += `| 🟠 High | ${report.summary.high} |\n`
    md += `| 🟡 Medium | ${report.summary.medium} |\n`
    md += `| 🔵 Low | ${report.summary.low} |\n`
    md += `| ⚪ Info | ${report.summary.info} |\n`
    md += `| **Total** | **${report.summary.total}** |\n\n`

    md += this.buildOwaspScorecard(report)

    // Topo: ação prioritária — ordem do LLM quando houver, senão critical/high.
    md += this.buildPriorityBlock(report)

    const severityTitles: Record<Severity, string> = {
      critical: '🔴 CRÍTICO',
      high: '🟠 ALTO',
      medium: '🟡 MÉDIO',
      low: '🔵 BAIXO',
      info: '⚪ INFORMATIVO',
    }

    for (const severity of severities) {
      const findings = grouped.get(severity)!
      if (findings.length === 0) continue

      md += `## ${severityTitles[severity]} (${findings.length})\n\n`

      for (const f of findings) {
        md += `### ${f.title}\n\n`
        md += `**Agente:** \`${f.agent}\` | **Categoria:** \`${f.category}\`\n`
        if (f.confidence === 'low') {
          md += `**Confiança:** 🔵 baixa — heurístico ou em arquivo propenso a falso-positivo (teste/fixture/exemplo). Para revisão; **não** derruba o build.\n`
        }
        if (f.endpoint) md += `**Endpoint:** \`${f.endpoint}\`\n`
        md += `\n${f.description}\n\n`
        if (f.evidence) {
          md += `**Evidência:**\n\`\`\`\n${f.evidence}\n\`\`\`\n\n`
        }
        md += `**Correção:** ${f.recommendation}\n\n`
        md += this.renderProposedFix(f)
        if (f.references && f.references.length > 0) {
          md += `**Referências:** ${f.references.map(r => `[${r}](${r})`).join(' · ')}\n\n`
        }
        md += `---\n\n`
      }
    }

    if (suprimidos.length > 0) {
      md += `## 🔇 Suprimidos (${suprimidos.length})\n\n`
      md += `> Marcados como falso-positivo em \`config.suppressions\`. Fora do resumo, do scorecard e do veredito.\n\n`
      for (const f of suprimidos) md += `- **${f.title}** (\`${f.agent}\`, ${f.severity}, id \`${f.id}\`)\n`
      md += `\n`
    }

    if (isAuditReport(report)) {
      md += this.buildTransparencySection(report)
    }

    md += `---\n\n`
    md += `*Gerado pelo [Fracta](https://fracta.pro?ref=report&utm_source=fracta-report&utm_medium=report&utm_campaign=footer) — auditoria de segurança grátis e open-source para SaaS. Monitoramento contínuo + regressão em [fracta.pro](https://fracta.pro?ref=report).*\n`
    md += `*Feito pela PreviusIA, também criadora do [zap-api.tech](https://zap-api.tech?ref=fracta-report&utm_source=fracta-report&utm_medium=report&utm_campaign=crosssell) — API de WhatsApp para devs.*\n`
    return md
  }

  /**
   * Callout de veredito INCONCLUSIVO. A auditoria não conseguiu exercer o alvo
   * (tipicamente staging fora do ar), então a ausência de achados NÃO significa
   * "seguro" — deixa isso explícito no topo, com o motivo concreto.
   */
  /**
   * Scorecard de POSTURA por OWASP Top 10 2021 — sintetiza os achados numa foto de
   * maturidade ("limpo em N, exposto em M"), o que clientes (jurídico/LGPD) leem melhor
   * que uma lista. Classificação por sinal explícito (CWE/OWASP), nunca chute.
   */
  private buildOwaspScorecard(report: ScanReport | AuditReport): string {
    const rows = buildScorecard(report.findings, isAuditReport(report) ? report.checks : [])
    const owasp = rows.filter(r => /^A\d\d$/.test(r.id))
    const limpas = owasp.filter(r => r.count === 0 && r.verified).length
    const naoVerificadas = owasp.filter(r => r.count === 0 && !r.verified).length
    const emoji: Record<string, string> = { critical: '🔴', high: '🟠', medium: '🟡', low: '🔵', info: '⚪', none: '✅' }

    let md = `## 🎯 Postura por OWASP Top 10 (2021)\n\n`
    md += `Limpo em **${limpas}/10** categorias`
    if (naoVerificadas > 0) md += `; **${naoVerificadas} não verificada(s)** (nenhum check da categoria rodou, o que não significa "seguro")`
    md += `. Classificação por sinal explícito (CWE/OWASP-API); o que não tem sinal confiável fica em "Não classificado" (honestidade > cobertura fake).\n\n`
    md += `| Categoria | Achados | Pior | Status |\n|---|---|---|---|\n`
    for (const r of rows) {
      const parcial = r.notRun.length > 0 ? ` (parcial: ${r.notRun.join(', ')} não rodou)` : ''
      const status = r.maxSeverity !== 'none'
        ? `${emoji[r.maxSeverity]} ${r.maxSeverity}`
        : r.verified ? `✅ sem achados${parcial}` : '⊘ não verificado'
      md += `| ${r.id} — ${r.name} | ${r.count} | ${r.maxSeverity === 'none' ? '—' : r.maxSeverity} | ${status} |\n`
    }
    return md + '\n'
  }

  private buildInconclusiveCallout(report: AuditReport): string {
    const h = report.targetHealth
    const comErro = report.resumo?.checksComErro ?? []
    const motivo = h.stagingResponding === false
      ? 'o alvo (staging) não respondeu — a camada DAST não pôde ser exercida.'
      : h.repoAccessible === false
        ? 'o repositório obrigatório está inacessível — não houve o que auditar.'
        : comErro.length > 0
          ? `${comErro.length} verificação(ões) falhou(aram) com erro (${comErro.join(', ')}) — essa(s) dimensão(ões) NÃO foi(ram) medida(s).`
          : !report.checks.some(c => c.status === 'ok')
            ? 'nenhuma verificação rodou (todas puladas ou nenhuma selecionada).'
            : 'o alvo não pôde ser exercido nesta execução.'
    let md = `> ⚠️ **Veredito INCONCLUSIVO:** ${motivo}\n`
    md += `> **Ausência de achados aqui NÃO significa "seguro"** — apenas que a auditoria não rodou de ponta a ponta.\n`
    md += `> Garanta que o alvo está no ar e rode de novo.\n\n`
    return md
  }

  /**
   * Bloco de ação prioritária no topo do relatório. Quando a borda LLM produziu
   * uma `prioritization`, respeita exatamente essa ordem ("o que resolver primeiro")
   * e mostra o racional. Sem LLM, cai no determinístico: lista critical + high.
   * Nunca inventa nada — só referencia findings que existem no relatório.
   */
  private buildPriorityBlock(report: ScanReport | AuditReport): string {
    const ativos = report.findings.filter(f => f.status !== 'suppressed')
    const byId = new Map(ativos.map(f => [f.id, f]))
    const prioritization = isAuditReport(report) ? report.prioritization : undefined

    // Caminho LLM: ordem explícita de findings ids.
    if (prioritization && prioritization.order.length > 0) {
      const ordered = prioritization.order
        .map(id => byId.get(id))
        .filter((f): f is Finding => f !== undefined)

      if (ordered.length > 0) {
        let md = `## 🎯 Ação Prioritária\n\n`
        md += `> Ordem sugerida pela borda LLM (prioriza por contexto do SaaS; **não** altera severidade nem o conjunto de achados).\n\n`
        ordered.forEach((f, i) => {
          md += `${i + 1}. ${SEVERITY_EMOJI[f.severity]} **${f.title}** — \`${f.agent}\`\n`
        })
        if (prioritization.rationale) {
          md += `\n> ${prioritization.rationale.trim().replace(/\n+/g, '\n> ')}\n`
        }
        md += `\n`
        return md
      }
    }

    // Caminho determinístico: destaca critical + high CONFIRMADOS (confiança ≥ média) no
    // topo. Achado de confiança baixa aparece na sua seção, mas não é "ação prioritária".
    const topo = ativos.filter(
      f => (f.severity === 'critical' || f.severity === 'high') && f.confidence !== 'low',
    )
    if (topo.length === 0) return ''

    let md = `## 🎯 Ação Prioritária (${topo.length})\n\n`
    md += `> Achados de severidade **crítica/alta** — tratar primeiro.\n\n`
    for (const f of topo) {
      md += `- ${SEVERITY_EMOJI[f.severity]} **${f.title}** — \`${f.agent}\`\n`
    }
    md += `\n`
    return md
  }

  /**
   * Renderiza a correção PROPOSTA (gated) de um finding, se houver. Mostra
   * descrição, comando e/ou diff e — sempre — o risco de aplicar. Deixa explícito
   * que o Fracta NUNCA aplica a correção sozinho (regra 2/6).
   */
  private renderProposedFix(f: Finding): string {
    const fix = f.proposedFix
    if (!fix) return ''

    let md = `**🔧 Correção proposta (gated — não aplicada automaticamente):**\n\n`
    md += `${fix.description}\n\n`
    if (fix.command) {
      md += `\`\`\`bash\n${fix.command}\n\`\`\`\n\n`
    }
    if (fix.diff) {
      md += `\`\`\`diff\n${fix.diff}\n\`\`\`\n\n`
    }
    md += `**Risco de aplicar:** ${fix.riskOfApplying}\n\n`
    return md
  }

  /**
   * Transparência sobre o que NÃO foi verificado. Parte da robustez:
   * "não verificado" ≠ "seguro". Lista checks com erro e checks pulados.
   */
  private buildTransparencySection(report: AuditReport): string {
    const { resumo } = report
    let md = ''

    if (resumo.regressoes > 0) {
      md += `## ⏪ Regressões (${resumo.regressoes})\n\n`
      const regs = report.findings.filter(f => f.status === 'regression')
      for (const f of regs) {
        md += `- **${f.title}** (\`${f.agent}\`, ${f.severity}) — voltou a aparecer.\n`
      }
      md += `\n`
    }

    if (resumo.checksComErro.length > 0 || resumo.checksPulados.length > 0) {
      md += `## ⚠️ Checks que NÃO rodaram\n\n`
      md += `> Estes checks não produziram veredito. Ausência de achado aqui **não** significa "seguro".\n\n`

      const byAgent = new Map(report.checks.map(c => [c.agent, c]))

      if (resumo.checksComErro.length > 0) {
        md += `**Erro (falha isolada):**\n\n`
        for (const agent of resumo.checksComErro) {
          md += `- \`${agent}\` — ${byAgent.get(agent)?.motivo ?? 'erro não especificado'}\n`
        }
        md += `\n`
      }

      if (resumo.checksPulados.length > 0) {
        md += `**Pulados (sem dados de entrada):**\n\n`
        for (const agent of resumo.checksPulados) {
          md += `- \`${agent}\` — ${byAgent.get(agent)?.motivo ?? 'sem motivo registrado'}\n`
        }
        md += `\n`
      }
    }

    return md
  }
}
