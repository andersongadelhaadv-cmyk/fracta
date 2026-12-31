import type { Finding } from '@fracta/core'
import type { PassiveScanResult, ScanGrade } from '@fracta/web-scan'
import { sortBySeverity } from './grade-ui'
import { plainTitle, splitFindings } from './severity'

/** Um passo do resumo. Leva ao achado completo na mesma página. */
export interface SummaryFix {
  id: string
  title: string
  severity: Finding['severity']
  /** Pontos que esta correção traz sozinha. Só existe quando a soma dos itens bate com o total. */
  gain?: number
}

export interface FixPlan {
  /**
   * `best` = as que mais sobem a nota, simuladas com o grader. `floor` = nem as três tiram a nota
   * do lugar. `old-rules` = relatório de outra versão das regras. `severity` = sem simulação.
   */
  kind: 'best' | 'floor' | 'old-rules' | 'severity'
  fixes: SummaryFix[]
  /** Total de pontos a corrigir no relatório, para o texto não prometer mais do que há. */
  pending: number
  /** Só em `best`: a nota se todos os itens de `fixes` forem resolvidos por completo. */
  after?: { grade: ScanGrade; score: number; gain: number }
}

export interface ReportSummary {
  label: 'Principal risco encontrado' | 'Em resumo'
  headline: string
  note?: string
  plan: FixPlan | null
}

export const MAX_FIXES = 3

/**
 * O que cada falha permite que aconteça, em uma frase. Entre achados da mesma gravidade, o
 * primeiro desta lista é o principal. Começo de título, como em PLAIN_TITLES.
 */
const RISKS: ReadonlyArray<readonly [start: string, risk: string]> = [
  ['Site servido sem HTTPS', 'O site abre sem criptografia: senhas e dados digitados podem ser lidos ou alterados no caminho.'],
  ['Certificado TLS inválido', 'O certificado de segurança é inválido, e o navegador não consegue confirmar a identidade do site.'],
  ['CORS reflete origem arbitrária com credenciais', 'Um site malicioso pode ler dados de quem está logado no seu.'],
  ['CORS aceita a origem null (iframe em sandbox de qualquer site) com credenciais', 'Um site malicioso pode ler dados de quem está logado no seu.'],
  ['CORS aceita origem que apenas começa com o domínio do alvo com credenciais', 'Um site com nome parecido pode ler dados de quem está logado no seu.'],
  ['Security header ausente: strict-transport-security', 'O navegador não é obrigado a usar a conexão segura, e um acesso por Wi-Fi público pode ser interceptado.'],
  ['Security header inválido ou fraco: strict-transport-security', 'O navegador não é obrigado a usar a conexão segura, e um acesso por Wi-Fi público pode ser interceptado.'],
  ['SPF permissivo (+all)', 'Qualquer servidor pode enviar e-mail em nome do domínio, o que facilita golpes.'],
  ['Cookie de sessão sem flags', 'O cookie que mantém o visitante logado não tem todas as proteções, o que facilita o roubo da sessão.'],
  ['HTTP não redireciona', 'Quem chega por um link antigo (http://) navega sem criptografia.'],
  ['Sem registro DMARC', 'Falta a regra que barra e-mails falsos com o domínio do site, o que facilita golpes.'],
  ['DMARC inválido', 'A regra que barra e-mails falsos com o domínio do site está duplicada e não vale.'],
  ['Content-Security-Policy ausente', 'Se um script malicioso entrar na página, o navegador não tem uma regra para bloqueá-lo.'],
  ['CSP presente apenas em Report-Only', 'Se um script malicioso entrar na página, a regra do navegador só registra e não bloqueia.'],
  ['CSP ', 'A regra contra scripts estranhos existe, mas tem brechas que reduzem a proteção.'],
  ['Security header ausente: x-frame-options', 'Outro site pode exibir suas páginas dentro dele e levar o visitante a clicar no que não quer.'],
  ['Security header inválido ou fraco: x-frame-options', 'Outro site pode exibir suas páginas dentro dele e levar o visitante a clicar no que não quer.'],
  ['Security header ausente: x-content-type-options', 'O navegador pode executar como código um arquivo que deveria ser só imagem ou texto.'],
  ['Security header inválido ou fraco: x-content-type-options', 'O navegador pode executar como código um arquivo que deveria ser só imagem ou texto.'],
  ['Sem registro SPF', 'Falta a lista de quem pode enviar e-mail pelo domínio, o que facilita mensagens falsas.'],
  ['SPF inválido', 'A lista de quem pode enviar e-mail pelo domínio está duplicada e não vale.'],
  ['HSTS com validade curta', 'A regra que obriga a conexão segura dura pouco, e quem demora a voltar fica sem ela.'],
]

const rank = (f: Finding) => {
  const i = RISKS.findIndex(([start]) => f.title.startsWith(start))
  return i < 0 ? RISKS.length : i
}

/** O que corrigir, do mais grave ao mais leve; no empate, pelo impacto. Mesma ordem para a mesma análise. */
export function byPriority(findings: Finding[]): Finding[] {
  return sortBySeverity(splitFindings(findings).toFix.sort((a, b) => rank(a) - rank(b)))
}

export const toFixItem = (f: Finding): SummaryFix => ({ id: f.id, title: plainTitle(f.title), severity: f.severity })

/** "O site…" no meio da frase vira "o site…"; sigla fica como está. */
const inline = (title: string) => (/^\p{Lu}(?:\p{Ll}|\s)/u.test(title) ? title[0].toLowerCase() + title.slice(1) : title)
const stop = (text: string) => (/[.!?]$/.test(text) ? text : `${text}.`)

const SCOPE = 'A análise vê só a parte pública do site. Não cobre o que fica atrás do login nem substitui um teste completo.'

function headline(result: PassiveScanResult, pending: Finding[]): Omit<ReportSummary, 'plan'> {
  const worst = pending[0]
  if (result.verdict === 'inconclusive' || !result.grade) {
    const note = worst ? 'Sem ler a página não há nota. O resto não foi verificado.' : 'Não ter achados aqui não é bom sinal: é falta de verificação. Tente de novo mais tarde.'
    if (!worst) return { label: 'Em resumo', headline: 'Não dá para dizer se o site está bem protegido, porque a página não pôde ser lida.', note }
    if (worst.severity === 'critical') return { label: 'Principal risco encontrado', headline: riskOf(worst), note }
    return { label: 'Em resumo', headline: stop(`A página não pôde ser lida, mas já há o que corrigir: ${inline(plainTitle(worst.title))}`), note }
  }

  const errorPage = result.findings.find((f) => f.agent === 'HTTP Status')
  if (errorPage) {
    const code = /\bHTTP \d{3}\b/.exec(errorPage.title)?.[0].replace(' ', '\u00a0')
    return {
      label: 'Em resumo',
      headline: `O endereço analisado abre uma página de erro${code ? ` (${code})` : ''}, e a nota vale só para ela.`,
      note: 'Analise uma página que existe para conhecer a nota do site.',
    }
  }

  if (!worst) {
    const missed = result.checks.some((c) => c.status === 'skipped')
    return {
      label: 'Em resumo',
      headline: missed ? 'Nada a corrigir no que foi verificado, mas parte da análise não pôde ser feita.' : 'Nada a corrigir no que foi verificado.',
      note: SCOPE,
    }
  }
  if (result.grade === 'A') {
    return {
      label: 'Em resumo',
      headline: stop(`A nota é alta no que foi verificado, e ainda há o que ajustar: ${inline(plainTitle(worst.title))}`),
      note: SCOPE,
    }
  }
  if (worst.severity === 'low') {
    return {
      label: 'Em resumo',
      headline: `Nenhuma falha grave ou média apareceu no que foi verificado, mas há ${pending.length === 1 ? '1 ajuste leve' : `${pending.length} ajustes leves`} a fazer.`,
      note: SCOPE,
    }
  }
  return { label: 'Principal risco encontrado', headline: riskOf(worst) }
}

function riskOf(f: Finding): string {
  return RISKS[rank(f)]?.[1] ?? stop(plainTitle(f.title))
}

/**
 * Resumo do topo do relatório: regras fixas sobre os achados, sem IA. Não importa o motor, então
 * pode rodar no navegador; quem calcula o ganho na nota é `withFixPlan`, no servidor.
 */
export function summarize(result: PassiveScanResult): ReportSummary {
  const pending = byPriority(result.findings)
  return {
    ...headline(result, pending),
    plan: pending.length === 0 ? null : { kind: 'severity', fixes: pending.slice(0, MAX_FIXES).map(toFixItem), pending: pending.length },
  }
}
