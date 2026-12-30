import type { ScanGrade } from '@fracta/web-scan'

const SITE = 'https://fracta.pro'

/** Códigos prontos do badge. Cada um leva de volta ao relatório. */
export function badgeSnippets(shareId: string, grade: ScanGrade) {
  const src = `${SITE}/api/badge/${shareId}`
  const href = `${SITE}/r/${shareId}`
  return {
    html:
      `<a href="${href}" target="_blank" rel="noopener">\n` +
      `  <img src="${src}" alt="Segurança e LGPD analisadas por Fracta — nota ${grade}" width="150" height="40" />\n` +
      `</a>`,
    // Sem a nota no texto alternativo: o badge muda com a análise mais recente, o README não.
    markdown: `[![Segurança e LGPD analisadas por Fracta](${src})](${href})`,
  }
}
