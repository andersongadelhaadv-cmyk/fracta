import { join } from 'node:path'
import { tmpdir } from 'node:os'
import { copyFile, mkdtemp, rm, stat, writeFile } from 'node:fs/promises'
import type {
  SecurityAgent, ScanScope, Finding, AgentCategory, Severity, ProposedFix,
  CommandResult, CommandRunner,
} from '@fracta/core'
import { SkippedCheck, stableFindingId, runCommand } from '@fracta/core'

// npm severity → severidade do Fracta. A severidade vem da ferramenta, nunca do LLM.
const SEVERITY_MAP: Record<string, Severity> = {
  info: 'info', low: 'low', moderate: 'medium', high: 'high', critical: 'critical',
}

interface NpmAuditFix {
  name: string
  version: string
  isSemVerMajor: boolean
}

interface NpmAuditVuln {
  name: string
  severity: string
  range?: string
  via?: Array<string | { title?: string; url?: string; severity?: string }>
  fixAvailable?: boolean | NpmAuditFix
}

interface NpmAuditReport {
  vulnerabilities?: Record<string, NpmAuditVuln>
  metadata?: unknown
}

type AuditTool = 'npm' | 'pnpm'

/** Formato do `pnpm audit --json`: um registro por advisory, não por pacote. */
interface PnpmAuditReport {
  advisories?: Record<string, {
    module_name: string
    severity: string
    title?: string
    url?: string
    vulnerable_versions?: string
    patched_versions?: string
  }>
}

const SEVERITY_RANK = ['info', 'low', 'moderate', 'high', 'critical']

/** Agrupa os advisories do pnpm por pacote, no formato do npm (fica a pior severidade). */
function fromPnpm(report: PnpmAuditReport): NpmAuditReport {
  const vulnerabilities: Record<string, NpmAuditVuln> = {}
  for (const a of Object.values(report.advisories ?? {})) {
    const v = (vulnerabilities[a.module_name] ??= { name: a.module_name, severity: a.severity, via: [], fixAvailable: false })
    if (SEVERITY_RANK.indexOf(a.severity) > SEVERITY_RANK.indexOf(v.severity)) v.severity = a.severity
    v.via?.push({ title: a.title, url: a.url })
    v.range = [...new Set([...(v.range?.split(' || ') ?? []), a.vulnerable_versions ?? ''])].filter(Boolean).join(' || ')
    // "<0.0.0" é como o registro diz "não há versão corrigida".
    if (a.patched_versions && a.patched_versions !== '<0.0.0') v.fixAvailable = true
  }
  return { vulnerabilities }
}

/**
 * Detecta dependências vulneráveis via `npm audit`/`pnpm audit --json` (read-only).
 * A detecção é determinística — a severidade vem da própria ferramenta.
 * `skipped` (nunca falso "seguro") quando falta repoPath, package.json, lockfile ou a ferramenta;
 * nos dois últimos o projeto existe e deveria ter sido auditado, então o skip é degradado.
 * Correções são apenas PROPOSTAS (proposedFix com riskOfApplying), nunca aplicadas.
 */
export class DependenciesAgent implements SecurityAgent {
  name = 'DEPENDENCIES Agent'
  category: AgentCategory = 'deps'
  concurrency = 1
  timeoutMs = 120_000

  constructor(private readonly runner: CommandRunner = runCommand) {}

  async run(scope: ScanScope): Promise<Finding[]> {
    const repoPath = scope.target.repoPath
    if (!repoPath) {
      throw new SkippedCheck('sem repoPath — DependenciesAgent precisa do repositório local')
    }
    await this.ensurePackageJson(repoPath)

    const tool = await this.detectTool(repoPath)

    let result: CommandResult
    try {
      result = tool === 'pnpm'
        ? await this.runPnpmAudit(repoPath)
        : await this.runNpmAudit(repoPath)
    } catch (err) {
      const e = err as NodeJS.ErrnoException
      if (e.code === 'ENOENT') {
        throw new SkippedCheck(`${tool} não encontrado no PATH — não foi possível auditar dependências`, true)
      }
      throw err // erro real de execução → status: error (visível, não falso "seguro")
    }

    const audit = this.parse(result.stdout, tool)
    if (!audit) {
      const needsLock = /lockfile|package-lock|shrinkwrap|requires/i.test(result.stderr)
      throw new SkippedCheck(
        needsLock
          ? 'sem package-lock.json/npm-shrinkwrap — npm audit não pôde rodar de forma confiável'
          : `saída de ${tool} audit não pôde ser interpretada: ${result.stderr.slice(0, 200) || 'vazia'}`,
        true,
      )
    }

    return this.toFindings(scope, audit, tool)
  }

  /** Escolhe a ferramenta pelo lockfile. Sem nenhum lockfile, o próprio npm audit acusa a falta. */
  private async detectTool(repoPath: string): Promise<AuditTool> {
    const has = (file: string): Promise<boolean> => stat(join(repoPath, file)).then(() => true, () => false)
    if (await has('package-lock.json') || await has('npm-shrinkwrap.json')) return 'npm'
    if (await has('pnpm-lock.yaml')) return 'pnpm'
    for (const lock of ['yarn.lock', 'bun.lock', 'bun.lockb']) {
      if (await has(lock)) {
        throw new SkippedCheck(`projeto usa ${lock}, que o Fracta ainda não audita — dependências NÃO verificadas`, true)
      }
    }
    return 'npm'
  }

  /**
   * Audita uma CÓPIA em pasta temporária, nunca dentro do repositório: ele é código não
   * confiável, e lá o pnpm executaria o `.pnpmfile.cjs` e o npm obedeceria ao `.npmrc`, que
   * pode mandar variáveis de ambiente (`${TOKEN}`) para o servidor que o repositório escolher.
   */
  private async runPnpmAudit(repoPath: string): Promise<CommandResult> {
    return this.inTempCopy(repoPath, ['pnpm-lock.yaml'], async (dir) => {
      await writeFile(join(dir, 'package.json'), JSON.stringify({ name: 'fracta-audit', version: '0.0.0', private: true }))
      return this.runner('pnpm', ['audit', '--json'], { cwd: dir, timeoutMs: this.timeoutMs })
    })
  }

  private async runNpmAudit(repoPath: string): Promise<CommandResult> {
    return this.inTempCopy(repoPath, ['package.json', 'package-lock.json', 'npm-shrinkwrap.json'], (dir) =>
      this.runner('npm', ['audit', '--json'], { cwd: dir, timeoutMs: this.timeoutMs }))
  }

  private async inTempCopy(repoPath: string, files: string[], run: (dir: string) => Promise<CommandResult>): Promise<CommandResult> {
    const dir = await mkdtemp(join(tmpdir(), 'fracta-audit-'))
    try {
      for (const file of files) {
        // Arquivo ausente: a própria ferramenta acusa a falta do lockfile.
        await copyFile(join(repoPath, file), join(dir, file)).catch((e: NodeJS.ErrnoException) => { if (e.code !== 'ENOENT') throw e })
      }
      return await run(dir)
    } finally {
      await rm(dir, { recursive: true, force: true })
    }
  }

  private async ensurePackageJson(repoPath: string): Promise<void> {
    try {
      await stat(join(repoPath, 'package.json'))
    } catch {
      throw new SkippedCheck(`sem package.json em ${repoPath} — não parece um projeto Node`)
    }
  }

  private parse(stdout: string, tool: AuditTool): NpmAuditReport | null {
    try {
      const parsed = JSON.parse(stdout) as NpmAuditReport & PnpmAuditReport
      if (tool === 'pnpm') return parsed && typeof parsed.advisories === 'object' ? fromPnpm(parsed) : null
      if (parsed && typeof parsed === 'object' && ('vulnerabilities' in parsed || 'metadata' in parsed)) {
        return parsed
      }
      return null
    } catch {
      return null
    }
  }

  private toFindings(scope: ScanScope, audit: NpmAuditReport, tool: AuditTool): Finding[] {
    const findings: Finding[] = []
    const vulns = audit.vulnerabilities ?? {}

    for (const [name, vuln] of Object.entries(vulns)) {
      const severity = SEVERITY_MAP[vuln.severity] ?? 'info'
      const via = this.summarizeVia(vuln.via)
      const proposedFix = this.buildFix(name, vuln.fixAvailable, tool)

      findings.push({
        id: stableFindingId({ saas: scope.target.name, camada: this.category, rule: `${tool}-audit:${name}`, location: name }),
        runId: scope.runId,
        agent: this.name,
        category: this.category,
        camada: this.category,
        severity,
        title: `Dependência vulnerável: ${name} (${vuln.severity})`,
        description: `O pacote ${name}${vuln.range ? ` (faixa ${vuln.range})` : ''} tem vulnerabilidade ${vuln.severity} reportada por ${tool} audit.${via ? ` Via: ${via}.` : ''}`,
        evidence: `${tool} audit → ${name}: severity=${vuln.severity}${vuln.range ? `, range=${vuln.range}` : ''}`,
        recommendation: proposedFix.description,
        proposedFix,
        createdAt: new Date(),
      })
    }

    return findings
  }

  private summarizeVia(via: NpmAuditVuln['via']): string {
    if (!Array.isArray(via) || via.length === 0) return ''
    return via
      .map(v => (typeof v === 'string' ? v : v.title ?? v.url ?? ''))
      .filter(Boolean)
      .join('; ')
  }

  private buildFix(name: string, fix: NpmAuditVuln['fixAvailable'], tool: AuditTool): ProposedFix {
    if (fix === true && tool === 'pnpm') {
      return {
        description: `Atualize ${name} com \`pnpm update ${name} --recursive --depth Infinity\`; se vier de dependência indireta presa, use \`pnpm.overrides\`.`,
        command: `pnpm update ${name} --recursive --depth Infinity`,
        riskOfApplying: 'Muda versões no lockfile, inclusive de dependências indiretas; rode a suíte de testes depois.',
      }
    }
    if (fix === true) {
      return {
        description: `Rode \`npm audit fix\` para corrigir ${name} com updates compatíveis.`,
        command: 'npm audit fix',
        riskOfApplying: 'npm audit fix aplica apenas updates semver-compatíveis; rode a suíte de testes depois. Risco baixo, mas não nulo.',
      }
    }
    if (fix && typeof fix === 'object') {
      const major = fix.isSemVerMajor
      return {
        description: `Atualize ${name} para ${fix.name}@${fix.version}${major ? ' (MUDANÇA DE MAJOR — pode quebrar)' : ''}.`,
        command: `npm install ${fix.name}@${fix.version}`,
        riskOfApplying: major
          ? 'Atualização de major version: pode quebrar a API/comportamento. Leia o changelog e teste antes de aplicar.'
          : 'Atualização menor/patch: baixo risco; ainda assim rode os testes após aplicar.',
      }
    }
    return {
      description: `Sem correção automática para ${name}. Avalie substituir/remover a dependência ou aguardar patch upstream.`,
      riskOfApplying: 'Sem fix disponível: mitigar manualmente. Remover a dependência pode quebrar funcionalidade — valide o uso antes.',
    }
  }
}
