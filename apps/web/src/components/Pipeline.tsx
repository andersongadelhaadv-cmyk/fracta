const STEPS = [
  { title: 'Você informa o endereço', text: 'Sem cadastro e sem instalar nada.' },
  { title: 'Lemos o que é público', text: 'A página, os cookies e as configurações visíveis a qualquer visitante.' },
  { title: 'Aplicamos regras fixas', text: 'Nenhuma IA decide a nota. O que não dá para verificar fica marcado.' },
  { title: 'Você recebe nota e correções', text: 'De A a F, num relatório com link para compartilhar.' },
]

/** "Como funciona" em quatro passos. */
export function Pipeline() {
  return (
    <ol className="grid gap-x-8 gap-y-6 sm:grid-cols-2 lg:grid-cols-4">
      {STEPS.map((s, i) => (
        <li key={s.title} className="border-t border-border-strong pt-4">
          <span className="font-mono text-sm text-accent" aria-hidden>{i + 1}</span>
          <p className="mt-2 font-medium text-text">{s.title}</p>
          <p className="mt-1 text-[15px] leading-relaxed text-muted">{s.text}</p>
        </li>
      ))}
    </ol>
  )
}
