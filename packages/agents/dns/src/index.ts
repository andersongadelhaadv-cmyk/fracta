import { resolveTxt as dnsResolveTxt, resolveMx as dnsResolveMx } from 'node:dns/promises'
import { isIP } from 'node:net'
import type { SecurityAgent, ScanScope, Finding, AgentCategory, Severity, ProposedFix } from '@fracta/core'
import { SkippedCheck, stableFindingId } from '@fracta/core'

/** Resolver DNS injetável (default: node:dns). Permite testes herméticos, sem rede. */
export interface DnsResolver {
  resolveTxt(name: string): Promise<string[][]>
  resolveMx(name: string): Promise<Array<{ exchange: string; priority: number }>>
}

const defaultResolver: DnsResolver = {
  resolveTxt: (n) => dnsResolveTxt(n),
  resolveMx: (n) => dnsResolveMx(n),
}

export type SpfAll = 'fail' | 'softfail' | 'neutral' | 'pass' | 'none'
export type DmarcPolicy = 'none' | 'quarantine' | 'reject'

export interface EmailDnsResult {
  domain: string
  hasMx: boolean
  /** `count` > 1 = registro inválido (RFC 7208/7489): os receptores ignoram todos. */
  spf: { present: boolean; record?: string; all?: SpfAll; count?: number; hasRedirect?: boolean }
  dmarc: { present: boolean; record?: string; policy?: DmarcPolicy; subdomainPolicy?: DmarcPolicy; pct?: number; count?: number }
  /** `probed` = seletores que o DNS de fato respondeu. */
  dkim: { probed: string[]; found: string[] }
}

/** DNS divide TXT longos em vários chunks — junta antes de parsear. */
const joinTxt = (chunks: string[]): string => chunks.join('')

export function parseSpf(records: string[][]): EmailDnsResult['spf'] {
  const recs = records.map(joinTxt).filter((r) => /^v=spf1(?:\s|$)/i.test(r.trim()))
  const rec = recs[0]
  if (rec === undefined) return { present: false }
  const terms = rec.trim().split(/\s+/)
  const all = terms.find((t) => /^[-~?+]?all$/i.test(t))
  const map: Record<string, SpfAll> = { '-': 'fail', '~': 'softfail', '?': 'neutral', '+': 'pass' }
  return {
    present: true,
    record: rec,
    all: all ? (map[all[0]] ?? 'pass') : 'none', // "all" sem sinal vale "+all"
    count: recs.length,
    hasRedirect: terms.some((t) => /^redirect=./i.test(t)),
  }
}

export function parseDmarc(records: string[][]): EmailDnsResult['dmarc'] {
  const recs = records.map(joinTxt).filter((r) => /^v\s*=\s*dmarc1\s*(?:;|$)/i.test(r.trim()))
  const rec = recs[0]
  if (rec === undefined) return { present: false }
  const p = rec.match(/;\s*p\s*=\s*(none|quarantine|reject)\b/i)
  const sp = rec.match(/;\s*sp\s*=\s*(none|quarantine|reject)\b/i)
  const pct = rec.match(/;\s*pct\s*=\s*(\d+)\b/i)
  return {
    present: true,
    record: rec,
    policy: (p?.[1]?.toLowerCase() as DmarcPolicy) ?? 'none',
    subdomainPolicy: sp?.[1]?.toLowerCase() as DmarcPolicy | undefined,
    pct: pct ? Number(pct[1]) : undefined,
    count: recs.length,
  }
}

const DKIM_SELECTORS = ['google', 'default', 'selector1', 'selector2', 'k1', 'resend', 's1', 'dkim']

// Segundo nível do .br (categorias e cidades do Registro.br): em nome.med.br, o domínio é nome.med.br.
const BR_SECOND_LEVEL = new Set((
  'adm adv agr ai am api app arq art ato b bet bib bio blog bmd cim cng cnt com coop coz def des det dev ecn eco edu emp '
  + 'enf eng esp etc eti far flog fm fnd fot fst g12 geo ggf gov ia imb ind inf jor jus leg leilao lel log mat med mil '
  + 'mp mus net not ntr odo ong org ppg pro psc psi qsl radio rec rep seg slg social srv taxi tc tec teo tmp trd tur '
  + 'tv vet vlog wiki xyz zlg '
  + '9guacu abc aju anani aparecida barueri belem bhz boavista bsb campinagrande campinas caxias contagem cuiaba '
  + 'curitiba feira floripa fortal foz goiania gru jab jampa jdf joinville londrina macapa maceio manaus maringa '
  + 'morena natal niteroi osasco palmas poa pvh recife ribeirao rio riobranco riopreto salvador sampa santamaria '
  + 'santoandre saobernardo saogonca sjc slz sorocaba the udi vix'
).split(' ').map((s) => `${s}.br`))

const OTHER_TWO_LEVEL = new Set([
  'co.uk', 'org.uk', 'ac.uk', 'gov.uk', 'com.au', 'net.au', 'org.au', 'com.ar', 'com.mx', 'com.co', 'com.pt',
  'com.pe', 'com.uy', 'com.py', 'co.jp', 'co.nz', 'co.za', 'co.in', 'co.il', 'com.tr', 'com.cn', 'com.sg', 'com.hk',
])

// Plataformas em que cada cliente recebe um subdomínio: o DNS é da plataforma, não do cliente.
const HOSTING_SUFFIXES = [
  'vercel.app', 'netlify.app', 'github.io', 'gitlab.io', 'pages.dev', 'workers.dev', 'herokuapp.com', 'onrender.com',
  'fly.dev', 'web.app', 'firebaseapp.com', 'up.railway.app', 'azurewebsites.net', 'azurestaticapps.net', 'cloudfront.net',
  'amplifyapp.com', 'run.app', 'surge.sh', 'lovable.app', 'replit.app', 'repl.co', 'streamlit.app', 'ngrok.io',
  'ngrok.app', 'ngrok-free.app', 'myshopify.com', 'wixsite.com', 'webflow.io', 'blogspot.com', 'notion.site',
  'framer.app', 'framer.website', 'bubbleapps.io', 'supabase.co', 'trycloudflare.com',
]

const normalizeHost = (host: string): string => host.replace(/^www\./i, '').replace(/\.$/, '').toLowerCase()

const hostingSuffix = (host: string): string | undefined =>
  HOSTING_SUFFIXES.find((s) => normalizeHost(host).endsWith(`.${s}`))

/**
 * O dono do site controla o DNS de e-mail deste host? Não em IP, host interno (1 label) ou
 * subdomínio de plataforma: ali não há o que cobrar, e o check não se aplica.
 */
export const hasOwnEmailDns = (host: string): boolean => !isIP(host) && host.includes('.') && !hostingSuffix(host)

/** Algum mecanismo do SPF autoriza um remetente? `v=spf1 -all` puro declara que o domínio não envia. */
const spfHasSender = (record = ''): boolean =>
  record.trim().split(/\s+/).some((t) => /^[+?~]?(?:include|a|mx|ip4|ip6|exists|ptr|redirect)(?:[:=/]|$)/i.test(t))

/** Domínio registrável (eTLD+1) — SPF/DMARC vivem aqui, não no subdomínio. */
export function registrableDomain(host: string): string {
  const labels = normalizeHost(host).split('.')
  const last2 = labels.slice(-2).join('.')
  const suffix = hostingSuffix(host) ?? (BR_SECOND_LEVEL.has(last2) || OTHER_TWO_LEVEL.has(last2) ? last2 : labels.slice(-1)[0])
  return labels.slice(-(suffix.split('.').length + 1)).join('.')
}

/** Só estes códigos provam que o registro não existe; timeout, SERVFAIL e REFUSED não provam nada. */
const isAbsence = (err: unknown): boolean => ['ENOTFOUND', 'ENODATA'].includes((err as NodeJS.ErrnoException)?.code ?? '')

/** Postura de e-mail/DNS: SPF, DMARC, MX e DKIM (best-effort). Determinístico. */
export async function analyzeEmailDns(domain: string, resolver: DnsResolver = defaultResolver): Promise<EmailDnsResult> {
  const lookup = async <T>(p: Promise<T[]>): Promise<T[]> => {
    try {
      return await p
    } catch (err) {
      if (isAbsence(err)) return []
      const code = (err as NodeJS.ErrnoException)?.code ?? String(err)
      throw new SkippedCheck(`DNS de ${domain} não respondeu (${code}) — SPF/DMARC não verificados`, true)
    }
  }
  const [txt, mx, dmarcTxt] = await Promise.all([
    lookup(resolver.resolveTxt(domain)),
    lookup(resolver.resolveMx(domain)),
    lookup(resolver.resolveTxt(`_dmarc.${domain}`)),
  ])
  const probes = await Promise.all(
    DKIM_SELECTORS.map(async (sel) => {
      try {
        const r = await lookup(resolver.resolveTxt(`${sel}._domainkey.${domain}`))
        // p= vazio é chave REVOGADA (RFC 6376), não DKIM ativo.
        return { sel, found: r.map(joinTxt).some((x) => /(?:^|;)\s*p\s*=\s*[^;\s]/i.test(x)) }
      } catch {
        return null // best-effort: seletor sem resposta não derruba SPF/DMARC
      }
    }),
  )
  return {
    domain,
    // MX nulo (RFC 7505): exchange "." (o Node devolve "") declara que o domínio NÃO recebe e-mail.
    hasMx: mx.some((m) => m.exchange !== '' && m.exchange !== '.'),
    spf: parseSpf(txt),
    dmarc: parseDmarc(dmarcTxt),
    dkim: {
      probed: probes.flatMap((p) => (p ? [p.sel] : [])),
      found: probes.flatMap((p) => (p?.found ? [p.sel] : [])),
    },
  }
}

const REFS = ['https://datatracker.ietf.org/doc/html/rfc7208', 'https://datatracker.ietf.org/doc/html/rfc7489']

/**
 * Postura de e-mail/DNS (anti-spoofing/phishing). Determinístico (registros DNS são
 * fatos → confiança alta). SPF/DMARC protegem o domínio contra falsificação do "From"
 * — importa mesmo sem MX, porque phishing usa o NOME do domínio.
 */
export class DnsAgent implements SecurityAgent {
  name = 'DNS Agent'
  category: AgentCategory = 'security'
  concurrency = 1
  timeoutMs = 15_000

  constructor(private readonly resolver: DnsResolver = defaultResolver) {}

  async run(scope: ScanScope): Promise<Finding[]> {
    let host: string
    try { host = new URL(scope.target.url).hostname } catch { return [] }
    if (!hasOwnEmailDns(host)) return []
    const domain = registrableDomain(host)
    const r = await analyzeEmailDns(domain, this.resolver)
    return this.toFindings(scope, r)
  }

  private make(scope: ScanScope, rule: string, severity: Severity, title: string, description: string, recommendation: string, proposedFix?: ProposedFix, evidence?: string): Finding {
    return {
      id: stableFindingId({ saas: scope.target.name, camada: this.category, rule }),
      runId: scope.runId,
      agent: this.name,
      category: this.category,
      camada: this.category,
      severity,
      confidence: 'high', // registro DNS é fato
      title,
      description,
      recommendation,
      references: REFS,
      createdAt: new Date(),
      ...(proposedFix ? { proposedFix } : {}),
      ...(evidence ? { evidence } : {}),
    }
  }

  private toFindings(scope: ScanScope, r: EmailDnsResult): Finding[] {
    const out: Finding[] = []
    const d = r.domain
    // Domínio COM MX = medium; sem MX (não recebe, mas pode enviar) = low: prioridade menor.
    const missSev: Severity = r.hasMx ? 'medium' : 'low'
    const noMxHint = r.hasMx ? '' : ' O domínio não tem MX: não recebe e-mail, mas ainda pode enviar, e o NOME dele pode ser forjado.'

    // Só o próprio domínio pode declarar que não envia; a falta de MX não diz isso.
    const neverSends = !r.hasMx && r.spf.all === 'fail' && (r.spf.count ?? 1) === 1 && !spfHasSender(r.spf.record)

    // SPF
    if (!r.spf.present) {
      out.push(this.make(scope, 'dns-spf-missing', missSev,
        `Sem registro SPF em ${d}`,
        `O domínio ${d} não tem registro SPF (TXT v=spf1). Sem SPF, é mais fácil forjar e-mails com o seu domínio (phishing) — receptores não sabem quais servidores podem enviar em seu nome.${noMxHint}`,
        'Publique um registro SPF listando seus servidores de envio e termine com "-all" (hardfail). Se o domínio não envia e-mail, use apenas "v=spf1 -all".',
        {
          description: `Adicione um TXT no host "@" de ${d}: se NÃO envia e-mail, use exatamente  v=spf1 -all . Se envia, liste os remetentes e termine com -all, ex.:  v=spf1 include:_spf.resend.com -all .`,
          riskOfApplying: 'PROPOSTA — não aplicada. Se você envia e-mail, liste TODOS os remetentes (provedor transacional, ERP, etc.) ANTES de "-all", senão e-mail legítimo é rejeitado.',
        }))
    } else if ((r.spf.count ?? 1) > 1) {
      out.push(this.make(scope, 'dns-spf-multiple', missSev,
        `SPF inválido em ${d}: ${r.spf.count} registros`,
        `O domínio ${d} publica ${r.spf.count} registros SPF. Só pode haver um: com mais de um, os receptores tratam como erro e a proteção deixa de valer.`,
        'Junte todos os remetentes num único TXT v=spf1 e remova os demais.'))
    } else if (r.spf.all === 'pass') {
      out.push(this.make(scope, 'dns-spf-permissive', 'high',
        `SPF permissivo (+all) em ${d}`,
        `O SPF de ${d} termina com "+all", que autoriza QUALQUER servidor a enviar e-mail em nome do domínio — equivale a não ter proteção e facilita spoofing.`,
        'Troque "+all" por "-all" (hardfail), listando apenas os servidores de envio legítimos.',
        {
          description: `No TXT do host "@" de ${d}, troque o " +all " final por " -all ", mantendo os includes dos seus remetentes legítimos.`,
          riskOfApplying: 'PROPOSTA — confirme que todos os remetentes estão nos includes antes de trocar por -all.',
        },
        r.spf.record))
    } else if (r.spf.all === 'neutral') {
      out.push(this.make(scope, 'dns-spf-neutral', 'low',
        `SPF neutro (?all) em ${d}`,
        `O SPF de ${d} usa "?all" (neutral): não afirma nada sobre remetentes não listados, então não protege efetivamente contra spoofing.`,
        'Use "-all" (hardfail) ou ao menos "~all" (softfail) em vez de "?all".',
        {
          description: `No TXT do host "@" de ${d}, troque " ?all " por " -all " (mantendo os includes dos remetentes legítimos).`,
          riskOfApplying: 'PROPOSTA — confirme os remetentes antes de -all; se preferir cauteloso, use "~all".',
        },
        r.spf.record))
    } else if (r.spf.all === 'none' && !r.spf.hasRedirect) {
      out.push(this.make(scope, 'dns-spf-no-all', 'low',
        `SPF sem "all" em ${d}`,
        `O SPF de ${d} não termina com um mecanismo "all" nem usa redirect=. O resultado para remetentes não listados é neutro, então ele não protege contra spoofing.`,
        'Termine o registro com "-all" (hardfail) ou ao menos "~all" (softfail).',
        undefined,
        r.spf.record))
    }

    // DMARC
    if (!r.dmarc.present) {
      out.push(this.make(scope, 'dns-dmarc-missing', missSev,
        `Sem registro DMARC em ${d}`,
        `O domínio ${d} não tem DMARC (TXT em _dmarc.${d}). Sem DMARC, mesmo com SPF/DKIM os receptores não têm uma POLÍTICA para barrar e-mails forjados, e você não recebe relatórios de abuso.${noMxHint}`,
        neverSends
          ? `O SPF declara que o domínio não envia e-mail, então pode publicar direto: v=DMARC1; p=reject`
          : 'Publique um DMARC começando por p=none (monitorar) e evolua para p=quarantine e p=reject; use rua= para receber relatórios.',
        {
          description: !neverSends
            ? `Adicione um TXT no host "_dmarc.${d}":  v=DMARC1; p=none; rua=mailto:${r.hasMx ? `dmarc@${d}` : '<caixa que recebe e-mail>'}; fo=1  (monitora, não bloqueia). Após validar os relatórios, evolua para p=quarantine e depois p=reject.`
            : `Adicione um TXT no host "_dmarc.${d}":  v=DMARC1; p=reject  (o SPF "-all" sem remetentes já declara que o domínio não envia e-mail).`,
          riskOfApplying: 'PROPOSTA — p=none NÃO afeta entrega (só monitora). Só suba para quarantine/reject após confirmar que SPF/DKIM alinham no e-mail legítimo.',
        }))
    } else if ((r.dmarc.count ?? 1) > 1) {
      out.push(this.make(scope, 'dns-dmarc-multiple', missSev,
        `DMARC inválido em ${d}: ${r.dmarc.count} registros`,
        `Há ${r.dmarc.count} registros DMARC em _dmarc.${d}. Com mais de um, os receptores descartam todos e nenhuma política é aplicada.`,
        'Mantenha um único TXT v=DMARC1 em _dmarc.'))
    } else if (r.dmarc.policy === 'none') {
      out.push(this.make(scope, 'dns-dmarc-none', 'low',
        `DMARC em modo monitor (p=none) em ${d}`,
        `O DMARC de ${d} está com p=none: só monitora, NÃO instrui os receptores a barrar e-mail forjado. É o primeiro passo, mas não protege contra spoofing enquanto não endurecer.`,
        'Após validar os relatórios, evolua para p=quarantine e depois p=reject.',
        {
          description: `No TXT "_dmarc.${d}", troque  p=none  por  p=quarantine  (e depois  p=reject ), mantendo o rua=.`,
          riskOfApplying: 'PROPOSTA — suba a régua só após os relatórios rua= mostrarem que o e-mail legítimo passa.',
        },
        r.dmarc.record))
    } else {
      if (r.dmarc.subdomainPolicy === 'none') {
        out.push(this.make(scope, 'dns-dmarc-sp-none', 'low',
          `DMARC não protege subdomínios (sp=none) em ${d}`,
          `A política de ${d} bloqueia falsificação do domínio principal, mas sp=none libera qualquer subdomínio (ex.: cobranca.${d}).`,
          'Remova o sp=none (os subdomínios herdam o p=) ou use sp=reject.',
          undefined,
          r.dmarc.record))
      }
      if (r.dmarc.pct !== undefined && r.dmarc.pct < 100) {
        out.push(this.make(scope, 'dns-dmarc-pct', 'low',
          `DMARC aplicado só a ${r.dmarc.pct}% dos e-mails em ${d}`,
          `Com pct=${r.dmarc.pct}, parte dos e-mails falsificados escapa da política p=${r.dmarc.policy}.`,
          'Depois de validar os relatórios, remova o pct (o padrão é 100).',
          undefined,
          r.dmarc.record))
      }
    }

    // DKIM (best-effort, informativo)
    if (r.dkim.found.length === 0 && r.dkim.probed.length > 0 && r.hasMx) {
      out.push(this.make(scope, 'dns-dkim-not-found', 'info',
        `DKIM não detectado nos seletores comuns em ${d}`,
        `O domínio ${d} recebe e-mail (tem MX) mas não encontrei DKIM nos seletores comuns testados (${r.dkim.probed.join(', ')}). Best-effort: você pode usar um seletor diferente — isto é informativo, não penaliza.`,
        'Confirme que o e-mail transacional assina com DKIM (o seletor correto do seu provedor).',
        {
          description: `Ative DKIM no seu provedor de e-mail transacional — ele fornece o seletor e a chave pública a publicar como TXT em  <seletor>._domainkey.${d} .`,
          riskOfApplying: 'PROPOSTA — configuração no provedor; adiciona assinatura, sem quebrar entrega. Confirme o seletor correto.',
        }))
    }

    return out
  }
}
