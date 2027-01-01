import type { PassiveScanResult } from '@fracta/web-scan'
import type { ReportSummary } from './report-summary'

/** Mensagem para quem não programa mandar a quem cuida do site. Só repete o que está no relatório. */
export function shareMessage(host: string, result: Pick<PassiveScanResult, 'grade' | 'score'>, { headline, plan }: ReportSummary, reportUrl: string): string {
  const steps = plan?.fixes.map((f, i) => `${i + 1}. ${f.title}`) ?? []
  return [
    result.grade
      ? `Analisei o site ${host} no Fracta, e a nota de segurança foi ${result.grade} (${result.score} de 100).`
      : `Analisei o site ${host} no Fracta, e a página não pôde ser lida.`,
    headline,
    ...(steps.length ? ['', 'O que corrigir primeiro:', ...steps] : []),
    ...(plan?.after ? ['', `Com isso, a nota pode ir para ${plan.after.grade} (${plan.after.score}).`] : []),
    '', `O passo a passo está no relatório: ${reportUrl}`,
  ].join('\n')
}
