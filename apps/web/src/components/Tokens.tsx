import { Fragment } from 'react'

/** Comando ou nome técnico que quebra só nos espaços: `-y` e `x-frame-options` ficam inteiros. */
export function Tokens({ text }: { text: string }) {
  return text.split(' ').map((t, i) => (
    <Fragment key={i}>{i > 0 && ' '}<span className="inline-block max-w-full break-words">{t}</span></Fragment>
  ))
}
