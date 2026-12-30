// Cookie, header, título e erro de página vêm do site analisado: sem isto, um \x1b reescreve
// o terminal de quem roda.
// eslint-disable-next-line no-control-regex
const CONTROL = /[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff]+/g

/** Texto de terceiros em UMA linha, sem caracteres de controle e com tamanho limitado. */
export function clean(s: string, max = 200): string {
  const line = s.replace(CONTROL, ' ').trim()
  return line.length > max ? `${line.slice(0, max)}…` : line
}

/** Correção pode ser um trecho de código: mantém as linhas, limpas e recuadas. */
export function block(s: string): string {
  const lines = s.trim().split(/\r?\n/).map((l) => /^\s*/.exec(l)![0].replace(CONTROL, '') + clean(l, 400))
  return lines.map((l, i) => `         ${i === 0 ? '→' : ' '} ${l}`.trimEnd()).join('\n')
}
