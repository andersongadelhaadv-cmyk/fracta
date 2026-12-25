/**
 * Leitura de HTML do alvo em tempo LINEAR. O HTML é hostil por hipótese e roda no event
 * loop do site: regex como `<a[^>]*>…<\/a>` ou `<[^>]+>` são quadráticas quando a tag nunca
 * fecha, e uma página de 450 KB de `<a <a <a…` congelava o processo por ~23 s.
 * Regra aqui: cada busca avança o cursor ou encerra; nunca se relê o mesmo trecho.
 */

/** Troca cada tag por espaço. Um `<` sem `>` depois é texto. */
export function stripTags(html: string): string {
  let out = ''
  let pos = 0
  for (;;) {
    const open = html.indexOf('<', pos)
    const close = open === -1 ? -1 : html.indexOf('>', open + 1)
    if (close === -1) return out + html.slice(pos)
    out += html.slice(pos, open) + ' '
    pos = close + 1
  }
}

/**
 * Percorre `<tag …>conteúdo</tag>` na ordem do documento; para na primeira que não fecha.
 * Abertura cujos atributos não casam `attrsRe` é pulada sem engolir o que vem depois.
 */
export function* elements(html: string, tag: string, attrsRe?: RegExp): Generator<{ start: number; end: number; attrs: string; inner: string }> {
  const openRe = new RegExp(`<${tag}\\b`, 'gi')
  const closeRe = new RegExp(`</${tag}>`, 'gi')
  let open: RegExpExecArray | null
  while ((open = openRe.exec(html)) !== null) {
    const attrsStart = openRe.lastIndex
    const gt = html.indexOf('>', attrsStart)
    if (gt === -1) return
    const attrs = html.slice(attrsStart, gt)
    if (attrsRe && !attrsRe.test(attrs)) {
      openRe.lastIndex = gt + 1
      continue
    }
    closeRe.lastIndex = gt + 1
    const close = closeRe.exec(html)
    if (close === null) return
    yield { start: open.index, end: closeRe.lastIndex, attrs, inner: html.slice(gt + 1, close.index) }
    openRe.lastIndex = closeRe.lastIndex
  }
}

function dropElements(html: string, tag: string): string {
  let out = ''
  let pos = 0
  for (const el of elements(html, tag)) {
    out += html.slice(pos, el.start) + ' '
    pos = el.end
  }
  return out + html.slice(pos)
}

/** HTML → texto legível (tira script/style/tags) p/ a análise determinística da política. */
export function stripHtml(html: string): string {
  return stripTags(dropElements(dropElements(html, 'script'), 'style'))
    .replace(/&nbsp;/gi, ' ')
    .replace(/\s+/g, ' ')
    .trim()
}
