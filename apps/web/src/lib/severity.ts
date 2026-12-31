import type { Finding } from '@fracta/core'

/**
 * Cor da paleta com transparência, para fundo e borda de etiqueta. Colar hex no fim de uma
 * variável (`var(--x)33`) é CSS inválido: o navegador descarta a regra inteira.
 */
export function tint(color: string, percent: number): string {
  return `color-mix(in srgb, ${color} ${percent}%, transparent)`
}

/** Etiqueta colorida: texto cheio, borda e fundo discretos. */
export function chipStyle(color: string): { color: string; border: string; background: string } {
  return { color, border: `1px solid ${tint(color, 40)}`, background: tint(color, 10) }
}

const COUNT_LABEL: Record<Finding['severity'], [one: string, many: string]> = {
  critical: ['crítico', 'críticos'],
  high: ['alto', 'altos'],
  medium: ['médio', 'médios'],
  low: ['baixo', 'baixos'],
  info: ['informativo', 'informativos'],
}

export function countLabel(sev: Finding['severity'], n: number): string {
  return `${n} ${COUNT_LABEL[sev][n === 1 ? 0 : 1]}`
}

/**
 * Título em português claro, só para EXIBIR: o motor, a API e o JSON seguem com o título
 * técnico, que o relatório mostra logo abaixo. Título sem par aqui aparece como veio.
 * Vale o primeiro começo que casar: o mais específico vem antes.
 */
export const PLAIN_TITLES: ReadonlyArray<readonly [start: string, plain: string]> = [
  // Conexão
  ['Site servido sem HTTPS', 'O site abre sem conexão segura (HTTPS)'],
  ['HTTP não redireciona para HTTPS', 'O endereço http:// não leva à versão segura do site'],
  ['Certificado TLS inválido', 'O certificado de segurança do site é inválido'],
  ['Security header ausente: strict-transport-security', 'O site não obriga o navegador a usar conexão segura'],
  ['Security header inválido ou fraco: strict-transport-security', 'A regra que obriga a conexão segura está sem efeito'],
  ['HSTS com validade curta', 'A regra que obriga a conexão segura dura pouco tempo'],
  // Proteções do navegador
  ['Security header ausente: x-content-type-options', 'O navegador pode executar um arquivo comum como se fosse código'],
  ['Security header inválido ou fraco: x-content-type-options', 'A proteção contra arquivos executados como código está mal configurada'],
  ['Security header ausente: x-frame-options', 'Outros sites podem exibir suas páginas dentro deles'],
  ['Security header inválido ou fraco: x-frame-options', 'A proteção contra exibição dentro de outros sites está mal configurada'],
  ['Security header ausente: referrer-policy', 'O site não define o que revela a outros sites sobre a página de origem'],
  ['Security header inválido ou fraco: referrer-policy', 'O site pode revelar a outros sites o endereço completo das páginas'],
  ['Security header ausente: permissions-policy', 'O site não limita o uso de câmera, microfone e localização'],
  ['Security header inválido ou fraco: permissions-policy', 'A regra de câmera, microfone e localização está vazia'],
  // CSP
  ['Content-Security-Policy ausente', 'Falta a regra que bloqueia scripts estranhos (CSP)'],
  ['CSP presente apenas em Report-Only', 'A regra contra scripts estranhos (CSP) está só em modo de teste'],
  ["CSP com 'unsafe-inline' em script-src", 'A regra contra scripts estranhos (CSP) aceita código escrito direto na página'],
  ["CSP com 'unsafe-eval' em script-src", 'A regra contra scripts estranhos (CSP) aceita texto transformado em código'],
  ['CSP sem script-src nem default-src', 'A regra de segurança (CSP) não diz de onde os scripts podem vir'],
  ['CSP com script-src muito amplo', 'A regra contra scripts estranhos (CSP) aceita origens demais'],
  ['CSP sem default-src', 'A regra de segurança (CSP) não tem um padrão para o que não cita'],
  ["CSP sem object-src 'none'", 'A regra de segurança (CSP) não bloqueia plugins antigos'],
  ['CSP sem frame-ancestors', 'A regra de segurança (CSP) não diz quem pode exibir suas páginas'],
  ['CSP com frame-ancestors aberto', 'A regra de segurança (CSP) deixa qualquer site exibir suas páginas'],
  ['CSP sem form-action', 'A regra de segurança (CSP) não limita para onde os formulários enviam dados'],
  ['CSP com form-action aberto', 'A regra de segurança (CSP) deixa formulários enviarem dados a qualquer site'],
  ['CSP sem base-uri', 'A regra de segurança (CSP) não impede a troca do endereço base da página'],
  ['CSP com base-uri aberto', 'A regra de segurança (CSP) aceita qualquer endereço base na página'],
  ["CSP com 'unsafe-inline' em style-src", 'A regra de segurança (CSP) aceita estilos escritos direto na página'],
  ['CSP definida só em <meta>', 'A regra de segurança (CSP) está na página, e não na resposta do servidor'],
  // O que o servidor revela
  ['Header proibido presente: x-powered-by', 'O site revela a tecnologia que usa'],
  ['Server header expõe a versão do servidor', 'O servidor revela a versão do programa que usa'],
  ['Server header presente (informativo)', 'O servidor informa o nome do programa, sem a versão'],
  // CORS
  ['CORS wildcard', 'Outros sites podem ler esta página, sem os dados de quem está logado'],
  ['CORS reflete origem arbitrária com credenciais', 'Um site malicioso pode ler dados de quem está logado'],
  ['CORS aceita a origem null (iframe em sandbox de qualquer site) com credenciais', 'Um site malicioso pode ler dados de quem está logado'],
  ['CORS aceita origem que apenas começa com o domínio do alvo com credenciais', 'Um site com nome parecido pode ler dados de quem está logado'],
  ['CORS reflete origem arbitrária', 'O site aceita ser lido por mais sites do que precisa'],
  ['CORS aceita origem que apenas começa com o domínio do alvo', 'O site aceita ser lido por sites com nome parecido'],
  // Cookies
  ['Cookie de sessão sem flags de segurança', 'Cookies de sessão sem todas as proteções'],
  ['Cookie sem flags de segurança', 'Cookies sem todas as proteções'],
  // E-mail do domínio
  ['Sem registro SPF em', 'Falta a lista de quem pode enviar e-mail pelo domínio (SPF)'],
  ['SPF inválido em', 'A lista de quem pode enviar e-mail pelo domínio (SPF) está duplicada'],
  ['SPF permissivo (+all) em', 'Qualquer servidor pode enviar e-mail em nome do domínio (SPF)'],
  ['SPF neutro (?all) em', 'A lista de quem pode enviar e-mail (SPF) não barra os demais'],
  ['SPF sem "all" em', 'A lista de quem pode enviar e-mail (SPF) não barra os demais'],
  ['Sem registro DMARC em', 'Falta a regra que barra e-mails falsos com o seu domínio (DMARC)'],
  ['DMARC inválido em', 'A regra contra e-mails falsos (DMARC) está duplicada'],
  ['DMARC em modo monitor (p=none) em', 'A regra contra e-mails falsos (DMARC) só observa, não barra'],
  ['DMARC não protege subdomínios (sp=none) em', 'A regra contra e-mails falsos (DMARC) não cobre os subdomínios'],
  ['DMARC aplicado só a', 'A regra contra e-mails falsos (DMARC) vale só para parte das mensagens'],
  ['DKIM não detectado nos seletores comuns em', 'Não encontramos a assinatura dos e-mails do domínio (DKIM)'],
  // LGPD
  ['Política de Privacidade não verificada', 'Não foi possível verificar a Política de Privacidade'],
  ['Sem link visível de Política de Privacidade', 'Não encontramos a Política de Privacidade nesta página'],
  ['Rastreadores de terceiros detectados', 'A página tem rastreadores de outras empresas'],
  ['Cookie de rastreamento no primeiro acesso', 'Um cookie de rastreamento é gravado logo no primeiro acesso'],
  ['Política de Privacidade analisada automaticamente', 'O que a sua Política de Privacidade menciona'],
  ['Conteúdo protegido por bot-management', 'A proteção contra robôs impediu a leitura da página'],
]

export function plainTitle(title: string): string {
  return PLAIN_TITLES.find(([start]) => title.startsWith(start))?.[1] ?? title
}

/** `id` do título do achado na página do relatório: o resumo do topo aponta para ele. */
export const findingAnchor = (id: string): string => `achado-${id}`

/** `info` não desconta nota: fica separado do que é preciso corrigir. */
export function splitFindings(findings: Finding[]): { toFix: Finding[]; toKnow: Finding[] } {
  return { toFix: findings.filter((f) => f.severity !== 'info'), toKnow: findings.filter((f) => f.severity === 'info') }
}

export interface Fix {
  text: string
  /** A mesma correção em código pronto. Nunca o mesmo texto de novo. */
  example?: string
  command?: string
  caution?: string
}

/**
 * Uma correção por achado. O motor manda `recommendation` e, às vezes, `proposedFix` com o
 * mesmo conselho: aqui fica o mais concreto dos dois. `null` = não há o que fazer.
 */
export function fixFor(f: Finding): Fix | null {
  if (f.title.startsWith('Server header presente (informativo)')) return null // quem define é a CDN
  const p = f.proposedFix
  if (!p) return f.recommendation ? { text: f.recommendation } : null
  const rest = { command: p.command, caution: caution(p.riskOfApplying) }
  if (f.agent === 'DNS Agent') return { text: p.description, ...rest }
  if (p.description === f.recommendation || f.title === 'Content-Security-Policy ausente') return { text: f.recommendation, ...rest }
  // O motor separa um exemplo do outro com " ." e dois espaços: aqui, um por linha.
  return { text: f.recommendation, example: p.description.split(/ \.(?: {2,}|$)/).filter(Boolean).join('\n').replace(/: {2,}/g, ': '), ...rest }
}

/** O relatório já deixa claro que nada foi aplicado: sai o prefixo "PROPOSTA — não aplicada." */
function caution(risk: string | undefined): string | undefined {
  const text = risk?.replace(/^PROPOSTA — (?:não aplicada\. )?/, '')
  // Só palavra ganha maiúscula: `p=none` é valor de registro e fica como está.
  return text ? text.replace(/^[a-zà-ú]+(?=\s)/, (w) => w[0].toUpperCase() + w.slice(1)) : undefined
}
