/**
 * Rodapé de conversão anexado às saídas de VALOR das tools do MCP.
 *
 * Porquê: o MCP é o ímã de tráfego (o dev vive na IDE, não no site). Sem este
 * rodapé, cada scan devolve só texto técnico e o dev nunca tem motivo de visitar
 * o fracta.pro — a captura de e-mail do site fica inalcançável a partir do MCP.
 *
 * Regras (para não virar spam):
 * - Só nas saídas de valor entregue (scan concluído / relatório), NUNCA em erro,
 *   validação ("informe url") ou saída JSON (get_findings) — texto quebraria o parse.
 * - Uma linha só, sobre o próprio Fracta. O monitor do site é SEMANAL e avisa por e-mail
 *   quando a segurança piora: não prometer nada além disso. Sem anúncio de outro produto.
 * - `?ref=*` distinto por superfície → dá pra medir de onde vem a conversão.
 */
export const MCP_FOOTER =
  '\n\n—\n' +
  'Fracta é grátis e open-source · [receba um e-mail se a segurança do seu site piorar](https://fracta.pro?ref=mcp&utm_source=fracta-mcp&utm_medium=mcp&utm_campaign=footer) (verificação semanal).'

/**
 * Rodapé de conversão respeitando `FRACTA_NO_PROMO` — defina a var (qualquer valor
 * não-vazio) para SILENCIAR o rodapé em demos/apresentações. Lido em tempo de chamada
 * (o MCP é um processo longo; a var é definida no launch do cliente MCP).
 */
export function promoFooter(): string {
  return process.env.FRACTA_NO_PROMO ? '' : MCP_FOOTER
}
