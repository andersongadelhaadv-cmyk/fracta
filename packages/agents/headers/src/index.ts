import type { SecurityAgent, ScanScope, Finding, AgentCategory, StackType } from '@fracta/core'
import { FractaHttpClient, SkippedCheck, stableFindingId } from '@fracta/core'
import { analyzeCsp, CSP_MISSING_TITLE, CSP_REPORT_ONLY_TITLE, metaCsp, restrictsFraming } from './csp.js'
export { analyzeCsp, isCspAbsent, isCspFinding } from './csp.js'
export type { CspIssue } from './csp.js'

/**
 * O fetch junta headers repetidos numa única string separada por vírgula
 * (ex.: helmet + nginx emitindo `x-content-type-options: nosniff` resultam em
 * "nosniff, nosniff"). Quebra em tokens para validar valor-a-valor — assim um
 * header duplicado idêntico é aceito, mas um valor conflitante ainda é flagrado.
 */
const tokens = (v: string): string[] => v.split(',').map(s => s.trim()).filter(Boolean)

/** 180 dias: abaixo disso a proteção expira entre visitas pouco frequentes. */
const HSTS_MIN_MAX_AGE = 15_552_000

/** max-age do HSTS em segundos; `null` = inválido. Só o primeiro header vale (RFC 6797, 8.1). */
function hstsMaxAge(value: string): number | null {
  for (const directive of value.split(',')[0].split(';')) {
    const m = directive.trim().match(/^max-age\s*=\s*"?(\d+)"?$/i)
    if (m) return Number(m[1])
  }
  return null
}

const REFERRER_POLICIES = new Set([
  'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin',
  'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url',
])

/** O navegador usa o ÚLTIMO token que reconhece e ignora os demais. */
function effectiveReferrerPolicy(value: string): string | undefined {
  return tokens(value).map(t => t.toLowerCase()).filter(t => REFERRER_POLICIES.has(t)).pop()
}

/**
 * CDN/hosting providers that set the `server` header automatically.
 * The user cannot remove these at the origin — must inform them instead.
 */
const KNOWN_CDN_SERVERS = ['cloudflare', 'vercel', 'fastly', 'akamai', 'netlify', 'awselb', 'amazon']

function isKnownCdn(serverValue: string): boolean {
  const lower = serverValue.toLowerCase()
  return KNOWN_CDN_SERVERS.some(cdn => lower.includes(cdn))
}

/**
 * O risco real de um header `server`/`x-powered-by` é o disclosure de VERSÃO
 * (facilita fingerprinting de CVEs). Um `server` SEM versão (`cloudflare`, `vercel`,
 * `nginx` puro com server_tokens off) é apenas informativo e não-acionável — definido
 * por CDN/proxy, não removível na origem. `name/1.2` → tem versão. Vendor-agnóstico.
 */
function hasVersionToken(value: string): boolean {
  return /\/\s*\d/.test(value)
}

/** Header pronto para copiar. */
const READY_HEADERS: Record<string, string> = {
  'strict-transport-security': 'Strict-Transport-Security: max-age=31536000',
  'x-content-type-options': 'X-Content-Type-Options: nosniff',
  'x-frame-options': 'X-Frame-Options: SAMEORIGIN',
  'referrer-policy': 'Referrer-Policy: strict-origin-when-cross-origin',
  'permissions-policy': 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
}

/**
 * Returns a stack-aware fix snippet for a required security header.
 *
 * - nestjs / nodejs / express → helmet() example (noting what helmet covers and what it doesn't)
 * - nextjs → next.config.js `async headers()` example
 * - unknown/empty → neutral "configure seu servidor" guidance
 */
function requiredHeaderRec(headerName: string, stack: StackType[]): string {
  const has = (s: string) => stack.some(t => t.toLowerCase() === s)
  const ready = READY_HEADERS[headerName]
  const [key, value] = ready.split(': ')

  if (has('nextjs')) {
    return (
      `Adicione o header \`${ready}\` via \`next.config.js\`:\n` +
      `\`\`\`js\n` +
      `// next.config.js\n` +
      `module.exports = {\n` +
      `  async headers() {\n` +
      `    return [{ source: '/(.*)', headers: [{ key: '${key}', value: '${value}' }] }]\n` +
      `  },\n` +
      `}\n` +
      `\`\`\``
    )
  }

  if (has('nestjs') || has('nodejs') || has('express')) {
    // helmet sets: HSTS, X-Content-Type-Options, X-Frame-Options, Referrer-Policy automatically.
    // Permissions-Policy is NOT set by helmet by default — must be configured explicitly.
    if (headerName === 'permissions-policy') {
      return (
        `Adicione o header \`${ready}\` explicitamente — helmet **não** o define por padrão:\n` +
        `\`\`\`typescript\n` +
        `app.use(helmet());\n` +
        `app.use((_req, res, next) => {\n` +
        `  res.setHeader('${key}', '${value}');\n` +
        `  next();\n` +
        `});\n` +
        `\`\`\``
      )
    }
    return (
      `Adicione o header \`${ready}\`. O helmet já envia um valor adequado:\n` +
      `\`\`\`typescript\n` +
      `app.use(helmet()); // inclui ${headerName} automaticamente\n` +
      `\`\`\``
    )
  }

  // Neutral — unknown/empty stack
  return `Configure seu servidor/proxy para enviar o header:\n\`${ready}\``
}

/**
 * Returns a stack-aware recommendation for the `x-powered-by` forbidden header.
 */
function xPoweredByRec(stack: StackType[]): string {
  const has = (s: string) => stack.some(t => t.toLowerCase() === s)

  if (has('nextjs')) {
    return (
      `Desative o \`X-Powered-By\` em \`next.config.js\`:\n` +
      `\`\`\`js\n` +
      `// next.config.js\n` +
      `module.exports = { poweredByHeader: false }\n` +
      `\`\`\``
    )
  }

  if (has('nestjs') || has('nodejs') || has('express')) {
    return (
      `Desative o \`X-Powered-By\` no Express/NestJS:\n` +
      `\`\`\`typescript\n` +
      `app.disable('x-powered-by');\n` +
      `\`\`\``
    )
  }

  return `Configure seu servidor/proxy para omitir o header \`X-Powered-By\` nas respostas HTTP.`
}

/**
 * Returns a recommendation for the `server` forbidden header.
 * If the value identifies a CDN, explains the user cannot remove it at origin.
 */
function serverHeaderRec(serverValue: string, stack: StackType[]): string {
  if (isKnownCdn(serverValue)) {
    return (
      `O valor \`${serverValue}\` é definido pelo CDN/hosting provider e **não pode ser removido na origem**. ` +
      `É controlado pela infraestrutura (Cloudflare, Vercel, etc.). ` +
      `Considere configurar regras de transformação de headers no painel do seu CDN para ocultar ou substituir o valor, se necessário.`
    )
  }

  if (serverValue.toLowerCase().includes('nginx/')) {
    return 'Para esconder a versão, use `server_tokens off;` no `nginx.conf` e recarregue o nginx.'
  }

  const has = (s: string) => stack.some(t => t.toLowerCase() === s)

  if (has('nestjs') || has('nodejs') || has('express')) {
    return (
      `O header \`server\` é definido pelo servidor web/proxy (nginx, Apache), não pelo Node.js. ` +
      `Para ocultar a versão no nginx use \`server_tokens off;\` em \`nginx.conf\`. ` +
      `Para remoção completa do header instale o módulo \`headers-more-nginx-module\` e use \`more_clear_headers Server;\`.`
    )
  }

  if (has('nextjs')) {
    return (
      `O header \`server\` é definido pelo servidor web/proxy (nginx, Apache ou o servidor Next.js). ` +
      `Para ocultar a versão no nginx use \`server_tokens off;\` em \`nginx.conf\`. ` +
      `Para remoção completa instale \`headers-more-nginx-module\` e use \`more_clear_headers Server;\`.`
    )
  }

  return (
    `O header \`server\` é definido pelo servidor web/proxy (nginx, Apache, etc.), não pela aplicação. ` +
    `Para ocultar a versão no nginx use \`server_tokens off;\` em \`nginx.conf\`. ` +
    `Para remoção completa instale \`headers-more-nginx-module\` e use \`more_clear_headers Server;\`.`
  )
}

/** HSTS não se desfaz na hora: quem já visitou o site guarda a regra pelo prazo enviado. */
const HSTS_CAUTION = '\nAntes, confirme que o site inteiro abre em HTTPS: depois de ativado, o navegador de quem já visitou recusa HTTP até o prazo acabar.'

const REQUIRED_HEADERS: Array<{
  name: string
  severity: Finding['severity']
  validate: (value: string) => boolean
  missing: string
  invalid: string
}> = [
  {
    name: 'strict-transport-security',
    severity: 'high',
    validate: v => (hstsMaxAge(v) ?? 0) > 0,
    missing: 'Sem HSTS, o navegador aceita abrir o site por HTTP e a conexão pode ser interceptada.',
    invalid: 'HSTS presente mas sem efeito: sem max-age válido (ou com max-age=0) o navegador não força HTTPS — equivale a não ter o header.',
  },
  {
    name: 'x-content-type-options',
    severity: 'medium',
    validate: v => { const t = tokens(v); return t.length > 0 && t.every(x => x.toLowerCase() === 'nosniff') },
    missing: 'Sem X-Content-Type-Options: nosniff, o navegador pode adivinhar o tipo do conteúdo e executar um arquivo como script.',
    invalid: 'X-Content-Type-Options presente mas com valor diferente de nosniff — o navegador ignora.',
  },
  {
    name: 'x-frame-options',
    severity: 'medium',
    validate: v => { const t = tokens(v); return t.length > 0 && t.every(x => x.toUpperCase() === 'DENY' || x.toUpperCase() === 'SAMEORIGIN') },
    missing: 'Sem X-Frame-Options nem frame-ancestors restritivo no CSP, a página pode ser embutida em iframe por qualquer site (clickjacking).',
    invalid: 'X-Frame-Options presente mas com valor que o navegador ignora (só DENY e SAMEORIGIN valem) e sem frame-ancestors restritivo no CSP.',
  },
  {
    name: 'referrer-policy',
    severity: 'low',
    validate: v => !['unsafe-url', 'no-referrer-when-downgrade', undefined].includes(effectiveReferrerPolicy(v)),
    missing: 'Referrer-Policy ausente: vale o padrão de cada navegador.',
    invalid: 'Referrer-Policy fraca ou inválida: com unsafe-url ou no-referrer-when-downgrade, a URL completa (com parâmetros) vai para outros sites; valor desconhecido é ignorado.',
  },
  {
    name: 'permissions-policy',
    severity: 'low',
    validate: v => v.length > 0,
    missing: 'Permissions-Policy ausente',
    invalid: 'Permissions-Policy vazia',
  },
]

export class HeadersAgent implements SecurityAgent {
  name = 'HEADERS Agent'
  category: AgentCategory = 'security'
  concurrency = 1
  timeoutMs = 15_000

  /**
   * `createClient` permite injetar um cliente HTTP endurecido (ex.: o
   * `@fracta/web-scan` injeta um cliente com dispatcher que valida o IP em
   * cada conexão, fechando SSRF por redirect). Sem ele, usa o cliente padrão
   * (comportamento histórico do CLI).
   */
  constructor(private readonly opts: { createClient?: (url: string) => FractaHttpClient } = {}) {}

  async run(scope: ScanScope): Promise<Finding[]> {
    const findings: Finding[] = []
    const { target } = scope
    const client = this.opts.createClient?.(target.url) ?? new FractaHttpClient(target.url)

    let res
    try {
      res = await client.request('/', { timeoutMs: this.timeoutMs })
    } catch (err) {
      // Alvo inacessível não é "seguro" nem é erro do check — é não-verificado.
      throw new SkippedCheck(`não foi possível conectar a ${target.url}: ${String(err)}`)
    }

    // Página de erro do servidor/proxy não representa o site: não dá para dar nota a ela.
    if (res.status >= 500) {
      throw new SkippedCheck(`${target.url} respondeu HTTP ${res.status} — headers de uma página de erro não representam o site`, true)
    }

    const headers = res.headers
    const headerCsp = (headers['content-security-policy'] ?? '').trim()
    const csp = [headerCsp, metaCsp(res.raw)].filter(Boolean).join(', ')

    const mk = (
      rule: string,
      severity: Finding['severity'],
      title: string,
      description: string,
      recommendation: string,
      extra: Partial<Finding> = {},
    ): Finding => ({
      id: stableFindingId({ saas: target.name, camada: this.category, rule, location: target.url }),
      runId: scope.runId,
      agent: this.name,
      category: this.category,
      camada: this.category,
      severity,
      title,
      description,
      recommendation,
      references: ['https://owasp.org/www-project-secure-headers/'],
      createdAt: new Date(),
      ...extra,
    })

    for (const rule of REQUIRED_HEADERS) {
      // frame-ancestors tem precedência sobre X-Frame-Options em todo navegador atual.
      if (rule.name === 'x-frame-options' && restrictsFraming(headerCsp)) continue
      const value = headers[rule.name] ?? ''
      if (!value || !rule.validate(value)) {
        findings.push(mk(
          `header-missing:${rule.name}`,
          rule.severity,
          `Security header ${value ? 'inválido ou fraco' : 'ausente'}: ${rule.name}`,
          value ? rule.invalid : rule.missing,
          requiredHeaderRec(rule.name, target.stack ?? []) + (rule.name === 'strict-transport-security' ? HSTS_CAUTION : ''),
          value ? { evidence: `${rule.name}: ${value.slice(0, 200)}` } : {},
        ))
      }
    }

    const hsts = headers['strict-transport-security'] ?? ''
    const maxAge = hstsMaxAge(hsts)
    if (maxAge !== null && maxAge > 0 && maxAge < HSTS_MIN_MAX_AGE) {
      findings.push(mk(
        'hsts-short-max-age', 'medium',
        'HSTS com validade curta (menos de 180 dias)',
        `O HSTS expira em ${maxAge} segundos. Quem volta ao site depois disso fica de novo sem a proteção na primeira conexão.`,
        `Depois de confirmar que todo o domínio funciona em HTTPS, envie por 1 ano:\n\`${READY_HEADERS['strict-transport-security']}\``,
        { evidence: `strict-transport-security: ${hsts.slice(0, 200)}` },
      ))
    }

    // ── Content-Security-Policy: análise PROFUNDA (parseia a policy, não só presença) ──
    const cspReportOnly = (headers['content-security-policy-report-only'] ?? '').trim()
    if (!csp && !cspReportOnly) {
      findings.push(mk(
        'csp-missing', 'medium',
        CSP_MISSING_TITLE,
        'Sem CSP, o navegador não tem uma política para bloquear scripts/recursos injetados — é a defesa mais forte contra XSS. Ausência não é um buraco direto, mas é a camada que mais reduz o impacto de um XSS.',
        "Adicione um CSP. Comece em Report-Only para não quebrar o site:\n`Content-Security-Policy-Report-Only: default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'`\nSem violações legítimas, troque o nome do header para `Content-Security-Policy`. Em Next.js, use nonce por request.",
        { confidence: 'high', proposedFix: {
          description: "Baseline (endureça conforme o app):  Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self' . Suba primeiro como Content-Security-Policy-Report-Only para observar violações sem quebrar, depois troque para enforcement.",
          riskOfApplying: 'PROPOSTA — um CSP estrito pode quebrar scripts/estilos inline legítimos. Por isso: Report-Only primeiro, ajuste, e só então imponha. Em Next.js use nonce (senão a hidratação quebra).',
        } },
      ))
    } else if (!csp && cspReportOnly) {
      findings.push(mk(
        'csp-report-only', 'medium',
        CSP_REPORT_ONLY_TITLE,
        'Há um Content-Security-Policy-Report-Only, mas nenhum CSP em modo de imposição. Report-Only só coleta violações — NÃO bloqueia scripts injetados.',
        'Depois de validar as violações do Report-Only, publique a mesma policy como Content-Security-Policy (enforcement).',
        { confidence: 'high' },
      ))
    } else {
      const source = headerCsp ? 'content-security-policy' : '<meta http-equiv="Content-Security-Policy">'
      const evidence = `${source}: ${csp.length > 220 ? csp.slice(0, 220) + '…' : csp}`
      if (!headerCsp) {
        findings.push(mk(
          'csp-meta', 'info',
          'CSP definida só em <meta> (frame-ancestors e report-uri não valem ali)',
          'O navegador aplica o CSP da tag <meta>, mas ignora nela frame-ancestors, report-uri e sandbox, e não protege o que vem antes da tag no HTML.',
          'Quando puder, envie a mesma política no header `Content-Security-Policy`.',
          { confidence: 'high', evidence },
        ))
      }
      const framingReported = findings.some(f => f.title.endsWith(': x-frame-options'))
      for (const issue of analyzeCsp(csp)) {
        let { severity, detail } = issue
        if (issue.rule === 'csp-no-frame-ancestors') {
          // Clickjacking conta uma vez: o achado de X-Frame-Options já cobre os dois.
          if (framingReported || !headerCsp) continue
          if (!/frame-ancestors/i.test(headerCsp)) {
            severity = 'info'
            detail = 'O X-Frame-Options já impede que outros sites embutam a página. frame-ancestors é o substituto moderno dele e permite liberar origens específicas.'
          }
        }
        findings.push(mk(issue.rule, severity, issue.title, detail, issue.recommendation, { confidence: 'high', evidence }))
      }
    }

    // x-powered-by: vaza framework/versão → sempre low.
    if (headers['x-powered-by']) {
      const v = headers['x-powered-by'] as string
      findings.push(mk(
        'header-forbidden:x-powered-by',
        'low',
        'Header proibido presente: x-powered-by',
        'X-Powered-By expõe o framework/versão',
        xPoweredByRec(target.stack ?? []),
        { evidence: `x-powered-by: ${v}` },
      ))
    }

    // server: VERSÃO exposta (nginx/1.24.0, Apache/2.4.1) = risco de fingerprinting → low.
    // Sem versão (cloudflare, vercel, nginx puro) = informativo e não-acionável (CDN/proxy,
    // não removível na origem) → info (0 pontos): mostramos p/ transparência, mas não
    // descontamos nota por algo que o próprio relatório admite ser incontrolável.
    if (headers['server']) {
      const v = headers['server'] as string
      const versioned = hasVersionToken(v)
      findings.push(mk(
        'header-forbidden:server',
        versioned ? 'low' : 'info',
        versioned ? 'Server header expõe a versão do servidor: server' : 'Server header presente (informativo): server',
        versioned
          ? 'O header `server` revela a versão do servidor web (facilita fingerprinting de vulnerabilidades conhecidas).'
          : 'Header `server` presente, sem versão exposta — informativo: não desconta nota.',
        serverHeaderRec(v, target.stack ?? []),
        { evidence: `server: ${v}` },
      ))
    }

    await this.testCors(scope, client, findings, mk)

    return findings
  }

  private async testCors(
    scope: ScanScope,
    client: FractaHttpClient,
    findings: Finding[],
    mk: (
      rule: string,
      severity: Finding['severity'],
      title: string,
      description: string,
      recommendation: string,
      extra?: Partial<Finding>,
    ) => Finding,
  ): Promise<void> {
    // A terceira pega validação por prefixo/`includes`: https://alvo.com.evil.com passa por "alvo.com".
    const lookalike = `https://${new URL(scope.target.url).hostname}.evil.com`
    const origins = ['https://evil.com', 'null', lookalike]

    for (const origin of origins) {
      try {
        const res = await client.request('/', {
          headers: { Origin: origin },
          timeoutMs: 5_000,
        })

        const acao = res.headers['access-control-allow-origin'] ?? ''
        const credentials = res.headers['access-control-allow-credentials']?.trim() === 'true'
        const evidence = `Origin: ${origin} → Access-Control-Allow-Origin: ${acao}`
          + (credentials ? ', Access-Control-Allow-Credentials: true' : '')

        if (acao === '*') {
          findings.push(mk(
            'cors-wildcard',
            'info',
            'CORS wildcard: Access-Control-Allow-Origin: *',
            'Qualquer site pode ler esta resposta, mas sem os cookies do visitante: com `*` o navegador recusa credenciais. É normal em conteúdo público; só é problema se a resposta tiver dado restrito (rede interna ou acesso por IP).',
            'Se o conteúdo não for público, aceite apenas origens conhecidas:\n```typescript\napp.enableCors({ origin: [\'https://meuapp.com.br\'] });\n```',
            {
              evidence: `Origin: ${origin} → Access-Control-Allow-Origin: *`,
              references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'],
            },
          ))
          break // wildcard é estável independente da origem testada
        } else if (acao === origin && (credentials || origin !== 'null')) {
          const [rule, what] = origin === 'null'
            ? ['cors-null-origin', 'aceita a origem null (iframe em sandbox de qualquer site)']
            : origin === lookalike
              ? ['cors-origin-lookalike', 'aceita origem que apenas começa com o domínio do alvo']
              : ['cors-reflect', 'reflete origem arbitrária']
          findings.push(mk(
            rule,
            credentials ? 'high' : 'low',
            `CORS ${what}${credentials ? ' com credenciais' : ''}`,
            credentials
              ? 'Um site malicioso consegue fazer requisições com a sessão da vítima e LER a resposta, inclusive dados da conta.'
              : 'Sem Access-Control-Allow-Credentials o navegador não expõe respostas autenticadas por cookie, mas a política está mais aberta do que o necessário.',
            'Use uma allowlist explícita de origens no CORS config, com comparação exata.',
            { evidence, references: ['https://owasp.org/www-community/attacks/CORS_OriginHeaderScrutiny'] },
          ))
          if (rule === 'cors-reflect') break // quem reflete tudo também aceita as próximas: mesma causa
        }
      } catch { /* timeout ou rede — ignora esta origem */ }
    }
  }
}
