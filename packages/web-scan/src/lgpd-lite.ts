import type { Finding } from '@fracta/core'
import { stableFindingId } from '@fracta/core'
import { elements, stripHtml, stripTags } from './html-text.js'

const PRIVACY_HINT = /privacidade|privacy|pol[ií]tica de privacidade/i

/**
 * Sinais FORTES de banner/CMP de consentimento de cookies (best-effort, passivo).
 * Só marcadores inequívocos de um CMP: nomes de CMP conhecidos, rótulos de botão de
 * cookies, ou Google Consent Mode. NÃO inclui menções soltas a "lgpd"/"gdpr"/
 * "consentimento" — elas aparecem em qualquer rodapé/link de política de privacidade
 * e davam falso positivo ("vi sinais de banner" onde não há banner nenhum).
 */
const CONSENT_HINT = /aceitar cookies|gerenciar cookies|cookie[- ]?consent|consentimento de cookies|banner de cookies|onetrust|cookiebot|didomi|osano|usercentrics|\bcookie banner\b|consent mode|gtag\([^)]{0,100}consent/i

/** Rastreadores de terceiros detectáveis no HTML (client-side). */
const TRACKERS: Array<{ name: string; re: RegExp }> = [
  { name: 'Google Analytics / Tag Manager', re: /google-analytics\.com|googletagmanager\.com|\bgtag\s*\(/i },
  { name: 'Meta Pixel (Facebook)', re: /connect\.facebook\.net|fbevents\.js|\bfbq\s*\(/i },
  { name: 'Hotjar', re: /static\.hotjar\.com|\bhj\s*\(|hotjar\.com/i },
  { name: 'TikTok Pixel', re: /analytics\.tiktok\.com|\bttq\./i },
  { name: 'LinkedIn Insight', re: /snap\.licdn\.com/i },
  { name: 'Microsoft Clarity', re: /clarity\.ms/i },
]

/** Nomes de cookies de rastreamento conhecidos (não-essenciais). */
export const TRACKING_COOKIE = /^(_ga|_gid|_gat|_gcl|_fbp|_fbc|_hj|_clck|_clsk|_tt_|_uet|IDE|MUID|personalization_id)/i

const SPA_ROOT_ID = /(?<![\w-])id=["']?(?:root|app|__next|__nuxt)["']?(?=\s|$)/i

/**
 * Há um contêiner vazio em que React, Vue, Next e afins montam a página?
 * Tempo linear (ver html-text.ts): cada tag é lida uma vez e o cursor pula para depois dela.
 */
function hasSpaRoot(html: string): boolean {
  const open = /<(div|main|section)\b/gi
  for (let m = open.exec(html); m; m = open.exec(html)) {
    const gt = html.indexOf('>', open.lastIndex)
    if (gt === -1) return false
    if (SPA_ROOT_ID.test(html.slice(open.lastIndex, gt)) &&
      html.slice(gt + 1, gt + 1_100).trimStart().toLowerCase().startsWith(`</${m[1]!.toLowerCase()}>`)) return true
    open.lastIndex = gt + 1
  }
  return false
}

/** Atributo `href` de uma âncora (não casa `data-href`). Com teto: ele vai para a evidência do relatório. */
const HREF_RE = /(?<![\w-])href=["']([^"']{1,2048})["']/i

/**
 * Acha o href do link de Política de Privacidade no HTML (determinístico, sem JS).
 * Prefere href que pareça de política; cai no texto da âncora. null se não achar.
 */
export function findPrivacyHref(html: string): string | null {
  if (!html) return null
  const candidates: string[] = []
  for (const a of elements(html, 'a', HREF_RE)) {
    const href = HREF_RE.exec(a.attrs)?.[1]
    if (href && (PRIVACY_HINT.test(href) || PRIVACY_HINT.test(stripTags(a.inner)))) candidates.push(href)
  }
  if (candidates.length === 0) return null
  return candidates.find((h) => /privac|politica/i.test(h)) ?? candidates[0]
}

/**
 * Disclosures que a política DEVE conter (Art. 9º/18/33/41). Checagem determinística
 * por palavras-chave (zero LLM): heurística ampla pra evitar falso "ausente".
 */
const DISCLOSURES: Array<{ label: string; re: RegExp }> = [
  { label: 'encarregado/DPO e contato', re: /encarregad|\bDPO\b|data protection officer|respons[áa]vel pela prote[çc][ãa]o de dados/i },
  { label: 'base legal do tratamento', re: /base[s]? legal|hip[óo]tese[s]? de tratamento|leg[íi]timo interesse|execu[çc][ãa]o (do|de) contrato|\bconsentimento\b|obriga[çc][ãa]o legal|art(igo)?\.?\s*7[ºo°]?/i },
  { label: 'direitos do titular (Art. 18)', re: /direitos? do[s]? titular|art(igo)?\.?\s*18|portabilidade|anonimiza[çc][ãa]o|(direito|solicitar?).{0,40}(elimina|exclus|corre[çc])/i },
  { label: 'retenção/eliminação de dados', re: /reten[çc][ãa]o|por quanto tempo|prazo.{0,30}(armazena|conserva|guard)|art(igo)?\.?\s*1[56]\b/i },
  { label: 'transferência internacional (Art. 33)', re: /transfer[êe]ncia internacional|art(igo)?\.?\s*33|cl[áa]usulas?[- ]?padr[ãa]o|standard contractual|fora do (pa[íi]s|Brasil)/i },
]

function lgpdFinding(
  saas: string,
  runId: string,
  rule: string,
  severity: Finding['severity'],
  title: string,
  description: string,
  recommendation: string,
  evidence?: string,
): Finding {
  return {
    id: stableFindingId({ saas, camada: 'compliance', rule }),
    runId,
    agent: 'LGPD-lite (beta)',
    category: 'compliance',
    camada: 'compliance',
    severity,
    title,
    description,
    recommendation,
    references: ['https://www.gov.br/lgpd'],
    createdAt: new Date(),
    ...(evidence ? { evidence } : {}),
  }
}

/**
 * Heurística LGPD-lite (BETA, best-effort, passiva — não executa JS). Três sinais:
 * 1) Ausência de link de Política de Privacidade → low (transparência, Art. 9º).
 * 2) Rastreadores de terceiros no HTML → **info (0 pts)**: passivamente não dá pra
 *    verificar consentimento, então informamos sem penalizar (honestidade — penalizar
 *    todo site com Google Analytics seria desonesto). Avisa se há/não banner de consentimento.
 * 3) Cookie de rastreamento setado no 1º acesso (via Set-Cookie, server-side) → low:
 *    observação concreta de cookie não-essencial antes de qualquer interação.
 * 4) Se a Política de Privacidade foi lida (`policy`), análise DETERMINÍSTICA do texto
 *    (palavras-chave, zero LLM): quais disclosures do Art. 9º/18/33/41 ela menciona ou não.
 * Cada finding é rotulado beta e pode ser falso-positivo.
 */
export function checkLgpdLite(
  html: string,
  setCookies: string[],
  saas: string,
  runId: string,
  policy?: { text: string; url: string },
  botChallenge?: { vendor: string },
  truncated = false,
): Finding[] {
  // Honestidade: se o alvo respondeu com desafio de bot-management, NÃO inferimos
  // "sem política/rastreadores" a partir da página de desafio (seria falso). Dizemos
  // a verdade — não conseguimos ler — e enquadramos como sinal de segurança do alvo.
  if (botChallenge) {
    return [lgpdFinding(
      saas, runId, 'lgpd-content-blocked', 'info',
      `Conteúdo protegido por bot-management (${botChallenge.vendor}) — leitura passiva limitada`,
      `Não consegui ler o conteúdo da página automaticamente: o ${botChallenge.vendor} respondeu ao scan com um desafio de bot. Isso é um SINAL DE SEGURANÇA do seu site, não uma falha. Consequência honesta: passivamente não dá pra verificar Política de Privacidade, rastreadores nem cookies — e os headers/TLS refletem a borda do ${botChallenge.vendor}, não necessariamente a sua origem.`,
      `Para um diagnóstico do que está atrás da proteção, rode a análise autenticada (CLI). Se quiser um scan passivo mais fiel, libere o "FractaBot" no seu bot-management.`,
    )]
  }

  const out: Finding[] = []
  const h = html || ''

  // Possível casca de SPA: pouco texto e um script que não é de rastreador (esse não monta a
  // página). Página estática curta também cai aqui, então o texto não afirma que é SPA.
  const emptyShell = stripHtml(h).length < 200 &&
    [...elements(h, 'script')].some((s) => !TRACKERS.some((t) => t.re.test(s.attrs + s.inner)))

  // 1) Link de política de privacidade. Com a página lida só em parte (acima do teto), a
  //    ausência não prova nada: o link costuma ficar no rodapé. As duas variantes têm o mesmo
  //    id: a página passar a vir pronta do servidor não é um problema novo.
  if (!truncated && emptyShell && !PRIVACY_HINT.test(h)) {
    out.push(lgpdFinding(
      saas, runId, 'lgpd-no-privacy-link', 'info',
      'Política de Privacidade não verificada: o HTML tem pouco texto (LGPD-lite, beta)',
      `${hasSpaRoot(h)
        ? 'O HTML tem pouco texto e um contêiner vazio, típico de página montada por JavaScript.'
        : 'O HTML tem pouco texto; pode ser montado por JavaScript.'} Esta análise não executa JavaScript e não encontrou menção à Política de Privacidade no HTML recebido, então não dá para dizer se o link existe.`,
      'Confira no navegador se a Política de Privacidade está visível e com link na página inicial.',
    ))
  } else if (!truncated && !PRIVACY_HINT.test(h)) {
    out.push(lgpdFinding(
      saas, runId, 'lgpd-no-privacy-link', 'low',
      'Sem link visível de Política de Privacidade (LGPD-lite, beta)',
      'Heurística beta: não encontrei menção a "política de privacidade" na página. A LGPD exige transparência sobre o tratamento de dados (Art. 9º). Pode ser falso-positivo (link em outra página).',
      'Publique e linke uma Política de Privacidade clara, com base legal e contato do encarregado (DPO).',
    ))
  }

  // 2) Rastreadores de terceiros (info — não penaliza)
  const trackers = TRACKERS.filter((t) => t.re.test(h)).map((t) => t.name)
  if (trackers.length > 0) {
    const hasConsent = CONSENT_HINT.test(h)
    out.push(lgpdFinding(
      saas, runId, 'lgpd-third-party-trackers', 'info',
      'Rastreadores de terceiros detectados (LGPD-lite, beta)',
      `Detectei rastreadores: ${trackers.join(', ')}. A LGPD exige base legal para tratar esses dados (Art. 7º). O guia de cookies da ANPD indica o consentimento como a base mais adequada para publicidade e rastreamento, e admite legítimo interesse em alguns casos. ${hasConsent ? 'Detectei sinais de banner de consentimento (CMP) — confirme que ele bloqueia os trackers ANTES do aceite.' : truncated || emptyShell ? 'A página foi lida só em parte (grande demais) ou tem pouco texto (pode ser montada por JavaScript): não dá para dizer se há banner de consentimento.' : 'NÃO detectei banner/CMP de consentimento no HTML — se a base legal for o consentimento, os trackers acima podem estar disparando antes dele. Rode a análise com browser p/ confirmar.'} Heurística beta (não executa JS); informativo, não penaliza a nota.`,
      'Documente a base legal de cada rastreador e explique-os na Política de Privacidade. Quando a base for o consentimento, bloqueie-os até o aceite.',
      `trackers: ${trackers.join(', ')}`,
    ))
  }

  // 3) Cookie de rastreamento setado no primeiro acesso (server-side)
  const trackingCookies = setCookies
    .map((c) => c.split('=')[0]?.trim() ?? '')
    .filter((name) => name && TRACKING_COOKIE.test(name))
  if (trackingCookies.length > 0) {
    out.push(lgpdFinding(
      saas, runId, 'lgpd-tracking-cookie-precons', 'low',
      'Cookie de rastreamento no primeiro acesso (LGPD-lite, beta)',
      `O(s) cookie(s) ${trackingCookies.join(', ')} — de rastreamento — foram definidos já no primeiro acesso, antes de qualquer interação. Se a base legal for o consentimento, ele deveria vir antes. O guia de cookies da ANPD admite legítimo interesse em alguns casos, como medição de audiência; avalie qual base se aplica.`,
      'Documente a base legal desses cookies. Se for o consentimento, só os defina depois do aceite.',
      `Set-Cookie: ${trackingCookies.join(', ')}`,
    ))
  }

  // 4) Leitura determinística da política de privacidade (quando lida com sucesso).
  if (policy && policy.text.trim().length > 200) {
    const covered: string[] = []
    const missing: string[] = []
    for (const d of DISCLOSURES) (d.re.test(policy.text) ? covered : missing).push(d.label)
    const desc = missing.length
      ? `Li automaticamente a sua Política de Privacidade. Ela MENCIONA: ${covered.join('; ') || '—'}. NÃO encontrei menção clara a: ${missing.join('; ')}. Análise determinística por palavras-chave (Art. 9º/18/33/41), sem IA — pode ser falso-positivo se a sua política usa outra redação.`
      : `Li automaticamente a sua Política de Privacidade: ela menciona todos os itens-chave que verifico — ${covered.join('; ')}. Análise determinística por palavras-chave; não substitui revisão jurídica.`
    out.push(lgpdFinding(
      saas, runId, 'lgpd-policy-analysis', 'info',
      'Política de Privacidade analisada automaticamente (LGPD-lite, beta)',
      desc,
      missing.length
        ? 'Revise a política para cobrir explicitamente os itens não encontrados, conforme os artigos da LGPD.'
        : 'Mantenha a política coerente com o tratamento real de dados.',
      `política lida: ${policy.url}`,
    ))
  }

  return out
}
