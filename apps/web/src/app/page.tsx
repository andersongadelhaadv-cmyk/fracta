import type { Metadata } from 'next'
import Link from 'next/link'
import { Header } from '@/components/Header'
import { ScanForm } from '@/components/ScanForm'
import { SampleReport } from '@/components/SampleReport'
import { Pipeline } from '@/components/Pipeline'
import { FleetProof } from '@/components/FleetProof'
import { ZapApiSupporter } from '@/components/ZapApiSupporter'
import { Footer } from '@/components/Footer'
import { CopyBlock } from '@/components/CopyBlock'
import { MCP_INSTALL_CMD, REPO_URL } from '@/lib/config'
import { gradedFleet } from '@/lib/fleet'
import { getStore } from '@/lib/scan-store'

// `/?url=...` é a mesma página: o canonical evita duplicata no índice.
export const metadata: Metadata = { alternates: { canonical: 'https://fracta.pro' } }

const ext = { target: '_blank', rel: 'noopener noreferrer' } as const
const H2 = 'max-w-3xl text-balance text-2xl font-semibold tracking-tight text-text sm:text-3xl'
const LEAD = 'max-w-2xl text-base leading-relaxed text-muted'
const LINK = 'text-accent underline-offset-4 hover:underline'

const EDITOR = [
  {
    title: 'No editor',
    text: 'O Claude Code usa o Fracta para examinar o projeto aberto: dependências vulneráveis, senhas esquecidas no código, falhas e LGPD.',
  },
  {
    title: 'A cada entrega',
    text: 'Pelo terminal, o Fracta entra na esteira de publicação e reprova a versão que trouxer um problema grave.',
  },
  {
    title: 'Cookies antes do aceite',
    text: 'Abre a página num navegador real e mostra quais rastreadores e cookies aparecem antes do consentimento.',
  },
]

const MEASURED = [
  ['Proteções do navegador', 'configurações que barram scripts estranhos e a exibição do seu site dentro de outro.'],
  ['Conexão segura', 'o site usa HTTPS, leva quem chega por HTTP para HTTPS e tem certificado válido.'],
  ['Cookies', 'se têm as proteções contra roubo e envio indevido.'],
  ['E-mail do domínio', 'se há regras que dificultam o envio de mensagens falsas em seu nome.'],
  ['Sinais de LGPD (beta)', 'procuramos a Política de Privacidade, conferimos por palavras-chave se ela cita itens como encarregado e direitos do titular, e apontamos rastreadores.'],
]

const NOT_MEASURED = [
  ['Nada de ataque', 'não tentamos invadir, adivinhar senha nem explorar falhas.'],
  ['Nada atrás do login', 'vemos só a parte pública do site.'],
  ['Não é certificado', 'nota A é bom sinal, mas não garante que o site é seguro nem que cumpre a LGPD.'],
  ['Não é parecer jurídico', 'a triagem de LGPD é automática e pode errar. A conclusão é de um profissional.'],
]

const TRUST = [
  ['Regras fixas', 'Nenhuma IA decide a nota. A mesma resposta do site gera sempre os mesmos achados.'],
  ['Diz quando não sabe', 'O que não foi verificado aparece assim no relatório. Site fora do ar fica sem nota.'],
  ['Código aberto', 'As regras são públicas e qualquer pessoa pode conferir como a nota é calculada.'],
  ['Testado com exemplos conhecidos', 'As regras de scripts e cookies são conferidas contra casos já classificados. Achou um erro? Relate, e nós avaliamos.'],
]

function List({ items }: { items: string[][] }) {
  return (
    <ul className="mt-5 space-y-4 text-[15px] leading-relaxed text-muted">
      {items.map(([name, text]) => (
        <li key={name}><span className="font-medium text-text">{name}:</span> {text}</li>
      ))}
    </ul>
  )
}

export default async function Home({ searchParams }: { searchParams: Promise<{ url?: string | string[] }> }) {
  const { url } = await searchParams
  const fleet = gradedFleet(getStore())
  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1}>
        {/* hero */}
        <section className="relative overflow-hidden border-b border-border">
          <div className="grid-backdrop pointer-events-none absolute inset-0" aria-hidden />
          <div className="relative mx-auto grid max-w-content grid-cols-1 items-center gap-12 px-5 pb-12 pt-5 sm:py-14 lg:grid-cols-[minmax(0,1.12fr)_minmax(0,1fr)] lg:gap-14 lg:py-12 2xl:py-20">
            <div>
              <p className="hidden font-mono text-[13px] uppercase tracking-wide text-accent sm:block">scanner gratuito de segurança e LGPD</p>
              {/* Cada metade é um bloco: a linha quebra entre elas, sem palavra sozinha. */}
              <h1 className="text-[1.75rem] font-semibold leading-[1.12] tracking-tight text-text sm:mt-4 sm:text-5xl">
                <span className="block text-balance">O que o seu site expõe</span>{' '}
                <span className="block text-balance">antes mesmo do login.</span>
              </h1>
              <p className="mt-4 max-w-xl leading-relaxed text-muted sm:mt-5 sm:text-lg sm:leading-relaxed">
                Digite o endereço e descubra em segundos <span className="text-text">onde o site está desprotegido e como
                corrigir</span>. Você recebe uma nota de A a F e sinais de LGPD.
              </p>
              <div className="mt-6 max-w-xl">
                <ScanForm autoFocus initialUrl={typeof url === 'string' ? url.slice(0, 2048) : ''} />
              </div>
              <p className="mt-4 text-sm text-text">Grátis, sem cadastro e com código aberto.</p>
            </div>
            <div className="relative">
              <div className="scanline" aria-hidden />
              <SampleReport />
            </div>
          </div>
        </section>

        {/* como funciona */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>Como funciona</h2>
            <div className="mt-8"><Pipeline /></div>
          </div>
        </section>

        {/* o que medimos / não medimos */}
        <section id="medimos" className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>O que a nota cobre, e o que não cobre</h2>
            <div className="mt-8 grid gap-5 md:grid-cols-2">
              <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
                <h3 className="font-mono text-[13px] uppercase tracking-wide text-[var(--grade-a)]">verificamos</h3>
                <List items={MEASURED} />
              </div>
              <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
                <h3 className="font-mono text-[13px] uppercase tracking-wide text-[var(--sev-high)]">não verificamos</h3>
                <List items={NOT_MEASURED} />
              </div>
            </div>
          </div>
        </section>

        {/* por que confiar */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <h2 className={H2}>Por que confiar na nota</h2>
            <p className={`mt-3 ${LEAD}`}>O Fracta foi criado por um advogado que também constrói e opera sistemas jurídicos.</p>
            <dl className="mt-8 grid gap-5 md:grid-cols-2">
              {TRUST.map(([name, text]) => (
                <div key={name} className="rounded-md border border-border bg-surface p-5 sm:p-6">
                  <dt className="font-medium text-text">{name}</dt>
                  <dd className="mt-2 text-[15px] leading-relaxed text-muted">{text}</dd>
                </div>
              ))}
            </dl>
          </div>
        </section>

        {/* notas reais dos sites da casa */}
        <FleetProof fleet={fleet} />

        {/* além do scanner web: MCP + CLI */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <p className="font-mono text-xs uppercase tracking-wide text-accent">para quem programa</p>
            <h2 className={`mt-3 ${H2}`}>No editor, o Fracta também examina o código.</h2>
            <p className={`mt-4 ${LEAD}`}>
              A análise roda na sua máquina, sem conta no Fracta. No editor, o resultado entra na conversa com o modelo de IA
              que você já usa.
            </p>
            <div className="mt-6 max-w-2xl"><CopyBlock text={MCP_INSTALL_CMD} /></div>
            <div className="mt-10 grid gap-8 md:grid-cols-3">
              {EDITOR.map((e) => (
                <div key={e.title}>
                  <h3 className="font-medium text-text">{e.title}</h3>
                  <p className="mt-2 text-[15px] leading-relaxed text-muted">{e.text}</p>
                </div>
              ))}
            </div>
            <Link href="/mcp" className={`mt-8 inline-block py-1 text-[15px] ${LINK}`}>Ver como instalar e usar →</Link>
          </div>
        </section>

        {/* LGPD: o que o comando de código cobre, com os números do documento e do benchmark */}
        <section className="border-b border-border">
          <div className="mx-auto max-w-content px-5 py-16">
            <p className="font-mono text-xs uppercase tracking-wide text-accent">LGPD no código</p>
            <h2 className={`mt-3 ${H2}`}>A sua política diz uma coisa e o sistema faz outra?</h2>
            <p className={`mt-4 ${LEAD}`}>
              O comando que lê o repositório compara a Política de Privacidade com os serviços que o código usa. Se ela nega
              enviar dados para fora do país e o código usa um serviço estrangeiro, ele aponta a divergência para você conferir.
            </p>
            <div className="mt-8 grid gap-5 md:grid-cols-2">
              <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
                <h3 className="font-medium text-text">Cobertura declarada</h3>
                <p className="mt-2 text-[15px] leading-relaxed text-muted">
                  Nosso roteiro de adequação tem 16 temas. O comando cobre bem 6, ajuda em parte de 5 e não cobre os outros 5,
                  que dependem de documentos e decisão humana.
                </p>
                <a {...ext} href={`${REPO_URL}/blob/master/docs/lgpd-16-dimensoes-cobertura.md`} className={`mt-3 inline-block py-1 text-[15px] ${LINK}`}>Ver tema por tema ↗</a>
              </div>
              <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
                <h3 className="font-medium text-text">Comparativo publicado</h3>
                <p className="mt-2 text-[15px] leading-relaxed text-muted">
                  Em julho de 2026, montamos um projeto com 18 falhas conhecidas. O Fracta achou 15: as 5 de LGPD, mas só 1 das 4
                  falhas de código. O teste é nosso e pode ser repetido.
                </p>
                <a {...ext} href={`${REPO_URL}/blob/master/docs/benchmark.md`} className={`mt-3 inline-block py-1 text-[15px] ${LINK}`}>Ver método e resultados ↗</a>
              </div>
            </div>
          </div>
        </section>

        {/* ecossistema */}
        <section>
          <div className="mx-auto max-w-content px-5 py-10">
            <ZapApiSupporter />
          </div>
        </section>
      </main>
      <Footer />
    </>
  )
}
