import { randomUUID } from 'node:crypto'
import type { Agent } from 'undici'
import type { Finding, ScanScope } from '@fracta/core'
import { stableFindingId } from '@fracta/core'
import { HeadersAgent } from '@fracta/agent-headers'
import { DnsAgent, hasOwnEmailDns } from '@fracta/agent-dns'
import { validateScanUrl, type AddressResolver } from './ssrf-guard.js'
import { PageClient, createSafeDispatcher } from './safe-fetch.js'
import { findCookieIssues } from './cookie-check.js'
import { checkLgpdLite, findPrivacyHref } from './lgpd-lite.js'
import { stripHtml } from './html-text.js'
import { detectBotChallenge } from './bot-challenge.js'
import { detectStack } from './detect-stack.js'
import { httpsFinding, tlsErrorCode } from './https-check.js'
import { grade } from './grader.js'
import { ENGINE_VERSION, SCAN_STAGES } from './types.js'
import type { PassiveScanResult, ScanCheck, ScanGrade, ScanProgress, ScanStage, ScanVerdict } from './types.js'

/** Prazo total do scan: abaixo dos 30s em que o nginx desiste e devolve 504. */
const SCAN_DEADLINE_MS = 22_000
const DNS_DEADLINE_MS = 10_000

/**
 * Orquestra SÓ checks passivos (apenas GETs, zero intrusão) reusando o motor Fracta:
 * o HEADERS agent existente + cookie flags + LGPD-lite. Todo fetch passa por um
 * cliente endurecido cujo dispatcher valida o IP em CADA conexão (fecha SSRF por
 * redirect e DNS rebinding). Honestidade: só emite nota se o check primário rodou;
 * alvo inacessível → veredito `inconclusive` com nota `null` (NUNCA 'F' nem verde falso).
 */
export class PassiveScanner {
  constructor(private readonly opts: { allowPrivateForTest?: boolean; resolve?: AddressResolver } = {}) {
    // Blindagem: o bypass de SSRF para fixtures locais NUNCA pode ser ligado fora de teste.
    if (opts.allowPrivateForTest && process.env.NODE_ENV !== 'test') {
      throw new Error('allowPrivateForTest só é permitido em ambiente de teste (NODE_ENV=test)')
    }
  }

  /** `onProgress` só observa: recebe cada etapa quando ela começa e termina, e uma falha dele não afeta o scan. */
  async scan(input: string, onProgress?: (event: ScanProgress) => void): Promise<PassiveScanResult> {
    const stages = trackStages(onProgress)
    stages.start('address')
    const allowPrivate = !!this.opts.allowPrivateForTest
    // Produção SEMPRE valida SSRF antes de tocar a rede. allowPrivate só p/ fixture local.
    const url = allowPrivate
      ? new URL(/^https?:\/\//.test(input) ? input : `https://${input}`)
      : await validateScanUrl(input, { resolve: this.opts.resolve })
    stages.end('address', 'done')
    const saas = url.hostname
    const runId = randomUUID()
    const dispatcher = createSafeDispatcher(allowPrivate, this.opts.resolve)
    const deadline = Date.now() + SCAN_DEADLINE_MS
    const page = new PageClient(url, deadline, dispatcher)

    const findings: Finding[] = []
    let headersRan = false
    let contentRan = false
    let httpsRan = false
    let redirectRan = false
    let finalUrl: string | undefined
    let detectedStack: string[] = []

    // Postura de e-mail/DNS (SPF/DMARC/DKIM): só queries DNS, independe da página → em paralelo.
    // Host de plataforma ou IP não tem DNS de e-mail do dono: check pulado, não "ok".
    const ownsEmailDns = hasOwnEmailDns(url.hostname)
    if (ownsEmailDns) stages.start('email-dns')
    else stages.end('email-dns', 'skipped')
    const dns = !ownsEmailDns ? null : within(new DnsAgent().run(this.scope('DNS Agent', saas, url, [], runId)), DNS_DEADLINE_MS)
      .then((f) => f, () => null) // DNS indisponível → check pulado, honesto
      .then((f) => { stages.end('email-dns', f ? 'done' : 'skipped'); return f })

    try {
      // 1) Conteúdo cru (1 GET passivo): cookies + LGPD-lite + DETECÇÃO DE STACK.
      //    Roda ANTES do HEADERS agent para alimentar o stack detectado → o agente
      //    entrega o fix EXATO (ex.: snippet de next.config.js em vez do genérico).
      stages.start('page')
      const res = await page.request('/', { timeoutMs: 8000 })
      const html = res.raw ?? ''
      const setCookie = res.setCookies ?? []
      detectedStack = detectStack(res.headers, html)
      const final = new URL(res.url || url)
      if (final.host !== url.host) finalUrl = final.origin + final.pathname

      // Se o alvo respondeu com desafio de bot-management, a "página" é o desafio —
      // não inferimos nada dela. Nota honesta e paramos os checks de conteúdo.
      const challenge = detectBotChallenge(res.status, res.headers, html)
      stages.end('page', isGradable(res.status) && !challenge.challenged ? 'done' : 'skipped')
      if (challenge.challenged && challenge.vendor) {
        findings.push(...checkLgpdLite(html, setCookie, saas, runId, undefined, { vendor: challenge.vendor }))
      } else if (isGradable(res.status)) {
        contentRan = true
        stages.start('cookies-lgpd')
        findings.push(...findCookieIssues(setCookie, saas, runId))
        const policy = await this.readPolicy(html, final, deadline, dispatcher)
        findings.push(...checkLgpdLite(html, setCookie, saas, runId, policy, undefined, res.truncated))
        stages.end('cookies-lgpd', 'done')
      }

      // 2) HEADERS agent (passivo) — reusa o motor, transporte endurecido injetado.
      //    Erro 5xx, bloqueio (401/403/429) e desafio de bot não são o site: não rendem nota.
      if (res.status >= 400 && res.status < 500 && !challenge.challenged) findings.push(httpStatusFinding(res.status, saas, runId))
      if (isGradable(res.status) && !challenge.challenged) {
        stages.start('headers')
        const scope = this.scope('HEADERS Agent', saas, url, detectedStack, runId)
        findings.push(...(await new HeadersAgent({ createClient: () => page }).run(scope)))
        headersRan = true
        stages.end('headers', 'done')
        if (!allowPrivate) {
          httpsRan = true
          stages.start('https')
          if (final.protocol === 'http:') findings.push(httpsFinding({ kind: 'no-https' }, final.hostname, runId))
          const plainHttp = await this.checkPlainHttp(final, deadline, dispatcher)
          redirectRan = plainHttp !== 'unknown'
          if (plainHttp === 'open' && final.protocol === 'https:') findings.push(httpsFinding({ kind: 'no-redirect' }, final.hostname, runId))
          stages.end('https', redirectRan ? 'done' : 'partial')
        }
      }
    } catch (e) {
      // Certificado inválido é um fato medido, não "site fora do ar". O resto é inconclusivo.
      const code = tlsErrorCode(e)
      if (code) {
        findings.push(httpsFinding({ kind: 'bad-certificate', code }, saas, runId))
        httpsRan = true
        stages.end('https', 'done')
      }
    }
    // O que ficou sem terminar até aqui não será verificado: a página já foi, só o DNS continua.
    for (const stage of SCAN_STAGES) if (stage !== 'email-dns') stages.end(stage, 'skipped')

    const dnsFindings = await dns
    const dnsRan = dnsFindings !== null
    findings.push(...(dnsFindings ?? []))
    void dispatcher.close().catch(() => { /* conexões já encerradas */ })

    const checks: ScanCheck[] = [
      { name: 'security-headers', status: headersRan ? 'ok' : 'skipped' },
      { name: 'https', status: httpsRan ? 'ok' : 'skipped' },
      { name: 'http-redirect', status: redirectRan ? 'ok' : 'skipped' },
      { name: 'cookies+lgpd', status: contentRan ? 'ok' : 'skipped' },
      { name: 'email-dns', status: dnsRan ? 'ok' : 'skipped' },
    ]

    // Honestidade (H2/H3): a nota só sai se o check PRIMÁRIO (headers) rodou — senão
    // estaríamos gradando sobre um subconjunto e chamando ausência de "seguro". Alvo
    // não avaliável → inconclusive + nota null (jamais 'F', que leria como "inseguro").
    const graded = headersRan
    const verdict: ScanVerdict = graded ? 'ok' : 'inconclusive'
    const g: { grade: ScanGrade | null; score: number | null } = graded
      ? grade(findings)
      : { grade: null, score: null }

    return {
      url: url.toString(),
      findings,
      grade: g.grade,
      score: g.score,
      verdict,
      checks,
      scannedAt: new Date().toISOString(),
      engine: ENGINE_VERSION,
      ...(finalUrl ? { finalUrl } : {}),
    }
  }

  private scope(agent: string, saas: string, url: URL, stack: string[], runId: string): ScanScope {
    return { target: { name: saas, url: url.toString(), stack }, depth: 'quick', agents: [agent], runId, startedAt: new Date() }
  }

  /** A porta 80 entrega página sem criptografia? Fechada também é seguro; sem resposta, não se sabe. */
  private async checkPlainHttp(site: URL, deadline: number, dispatcher: Agent): Promise<'open' | 'safe' | 'unknown'> {
    try {
      const res = await new PageClient(new URL(`http://${site.hostname}/`), deadline, dispatcher).request('/', { timeoutMs: 4000 })
      return res.status < 400 && res.url?.startsWith('http://') ? 'open' : 'safe'
    } catch (e) {
      return (e as { cause?: { code?: string } }).cause?.code === 'ECONNREFUSED' ? 'safe' : 'unknown'
    }
  }

  /**
   * Lê a Política de Privacidade (MESMO host da página final) p/ análise determinística do
   * Art. 9º. +1 GET passivo. Externa, com erro, cortada ou desafiada → segue sem ela (honesto).
   */
  private async readPolicy(html: string, finalUrl: URL, deadline: number, dispatcher: Agent): Promise<{ text: string; url: string } | undefined> {
    const href = findPrivacyHref(html)
    if (!href) return undefined
    try {
      const policyUrl = new URL(href, finalUrl)
      if (policyUrl.host !== finalUrl.host || !/^https?:$/.test(policyUrl.protocol)) return undefined
      const res = await new PageClient(policyUrl, deadline, dispatcher).request('/', { timeoutMs: 8000 })
      if (res.status !== 200 || res.truncated || detectBotChallenge(res.status, res.headers, res.raw).challenged) return undefined
      return { text: stripHtml(res.raw), url: policyUrl.toString() }
    } catch {
      return undefined
    }
  }
}

/** Cada etapa começa e termina no máximo uma vez, e quem observa nunca derruba o scan. */
function trackStages(onProgress?: (event: ScanProgress) => void) {
  const ended = new Set<ScanStage>()
  const emit = (event: ScanProgress) => {
    try {
      // Um observador `async` que falha viraria rejeição sem dono.
      Promise.resolve(onProgress?.(event) as unknown).catch(() => {})
    } catch { /* idem para o síncrono */ }
  }
  return {
    start: (stage: ScanStage) => emit({ stage, status: 'running' }),
    end: (stage: ScanStage, status: 'done' | 'partial' | 'skipped') => {
      if (ended.has(stage)) return
      ended.add(stage)
      emit({ stage, status })
    },
  }
}

const isGradable = (status: number): boolean => status < 500 && ![401, 403, 429].includes(status)

function httpStatusFinding(status: number, saas: string, runId: string): Finding {
  const evaluated = isGradable(status)
  return {
    id: stableFindingId({ saas, camada: 'security', rule: 'http-status' }),
    runId,
    agent: 'HTTP Status',
    category: 'security',
    camada: 'security',
    severity: 'info',
    title: evaluated ? `A página analisada é de erro (HTTP ${status})` : `O site recusou o acesso (HTTP ${status}) e não foi avaliado`,
    description: evaluated
      ? 'O endereço respondeu com uma página de erro. A nota vale para essa resposta e pode ser diferente da nota das páginas reais do site.'
      : 'O que chegou foi a resposta do bloqueio, não a página que os visitantes veem. Dar nota a ela seria enganoso.',
    evidence: `HTTP ${status}`,
    recommendation: evaluated ? 'Escaneie o endereço de uma página que existe.' : 'Escaneie uma página pública ou libere o FractaBot no firewall.',
    createdAt: new Date(),
  }
}

function within<T>(p: Promise<T>, ms: number): Promise<T> {
  let timer: NodeJS.Timeout
  const limit = new Promise<never>((_, reject) => { timer = setTimeout(() => reject(new Error('prazo esgotado')), ms) })
  return Promise.race([p, limit]).finally(() => clearTimeout(timer))
}
