import type { Metadata } from 'next'
import Link from 'next/link'
import { Wordmark } from '@/components/Wordmark'
import { Footer } from '@/components/Footer'
import { PRIVACY_EMAIL, REMOVAL_DAYS, removalMailto } from '@/lib/contact'
import { social } from '@/lib/seo'

const URL_PAGE = 'https://fracta.pro/privacidade'
const DESCRIPTION = 'Como o Fracta trata dados pessoais — em conformidade com a LGPD (Lei 13.709/2018).'

export const metadata: Metadata = {
  title: 'Política de Privacidade',
  description: DESCRIPTION,
  alternates: { canonical: URL_PAGE },
  ...social({ title: 'Política de Privacidade do Fracta', description: DESCRIPTION, url: URL_PAGE }),
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
  return (
    <section className="mt-8">
      <h2 className="font-mono text-xs uppercase tracking-wide text-accent">{title}</h2>
      <div className="mt-3 space-y-3 text-sm leading-relaxed text-muted">{children}</div>
    </section>
  )
}

export default function Privacidade() {
  return (
    <main className="min-h-screen">
      <header className="mx-auto flex max-w-content items-center justify-between px-5 py-5">
        <Link href="/"><Wordmark className="text-base" /></Link>
        <Link href="/" className="font-mono text-xs text-accent hover:underline">← voltar</Link>
      </header>

      <article className="mx-auto max-w-3xl px-5 py-10">
        <h1 className="text-3xl font-semibold tracking-tight text-text">Política de Privacidade</h1>
        <p className="mt-3 text-sm text-faint">
          Em conformidade com a LGPD (Lei 13.709/2018). Última atualização: dezembro de 2026.
        </p>
        <p className="mt-6 text-sm leading-relaxed text-muted">
          O Fracta é operado pela <span className="text-text">PreviusIA</span>. Aqui explicamos, de forma direta e honesta,
          quais dados tratamos e por quê. Resumo: pouquíssimos — não há login, cookies de análise só com o seu consentimento, não vendemos nada.
        </p>

        <Section title="O que coletamos">
          <ul className="list-disc space-y-2 pl-5">
            <li><span className="text-text">URL que você analisa</span> e o <span className="text-text">resultado do scan</span> — armazenados para gerar o link compartilhável do relatório. Do endereço, descartamos o que vem depois de <code>?</code> e <code>#</code>; o caminho (<code>/pagina</code>) fica. Quem tiver o link lê o relatório.</li>
            <li><span className="text-text">E-mail</span> — apenas se você pedir o monitoramento de um site. É opcional. Guardamos o e-mail, o site monitorado, as datas do pedido e da confirmação e a versão do texto que você aceitou.</li>
            <li><span className="text-text">Endereço IP</span> — usado em memória só para limitar abuso (rate-limit). Não é associado ao seu scan nem persistido junto com ele.</li>
          </ul>
          <p>Não há cadastro nem perfilamento, e não usamos pixels de publicidade.</p>
        </Section>

        <Section title="Cookies e Google Analytics">
          <p>Só se você clicar em <span className="text-text">Aceitar</span> no aviso de cookies usamos o <span className="text-text">Google Analytics 4</span> para contar visitas e saber quais páginas são úteis. Antes da sua escolha, ou se você recusar, o site não carrega o Google Analytics e não envia nada ao Google.</p>
          <p>Com o aceite, o Google Analytics grava os cookies <span className="text-text">_ga</span> e <span className="text-text">_ga_*</span> (validade de até 2 anos) e recebe dados de navegação: páginas visitadas, origem da visita, tipo de navegador e dispositivo e localização aproximada. Recursos de publicidade e o Google Signals ficam desligados. Nas páginas de relatório compartilhável, não enviamos o identificador do relatório nem o site analisado.</p>
          <p>Base legal: consentimento (LGPD art. 7º, I). Você pode mudar de ideia a qualquer momento em <span className="text-text">Preferências de cookies</span>, no rodapé; ao recusar, apagamos os cookies do Google Analytics do seu navegador.</p>
        </Section>

        <Section title="Medidor de visitas da Cloudflare">
          <p>A Cloudflare, por onde passa o tráfego do site, pode carregar nas páginas o próprio medidor de visitas (<span className="text-text">Cloudflare Web Analytics</span>). Ele não usa cookies e não depende da sua escolha no aviso de cookies, que vale para o Google Analytics.</p>
        </Section>

        <Section title="API pública">
          <p>A API (<code>/api/v1</code>) não pede chave nem cadastro e trata os mesmos dados que o formulário do site: guardamos a URL enviada, sem o que vem depois de <code>?</code> e <code>#</code>, e o resultado, que pode ser lido por quem tiver o link ou o identificador do relatório. Não envie URLs com dados pessoais.</p>
          <p>O endereço IP de quem chama a API fica só na memória do aplicativo, para contar as análises e aplicar o limite de uso. O aplicativo não o grava no relatório. Também contamos o total de análises feitas pela API, sem identificar quem as fez.</p>
        </Section>

        <Section title="Remoção de relatório">
          <p>É o dono do site analisado? <a href={removalMailto()} className="text-accent hover:underline">Peça a remoção do relatório</a> pelo e-mail {PRIVACY_EMAIL}, com o link do relatório. Tiramos do ar em até {REMOVAL_DAYS} dias.</p>
        </Section>

        <Section title="Para que usamos">
          <p>Prestar o serviço de análise, gerar o relatório compartilhável, evitar abuso da ferramenta e — se você pediu e confirmou — re-escanear o site toda semana e avisar por e-mail quando a segurança dele piorar. Nada além disso.</p>
        </Section>

        <Section title="Base legal">
          <p>Legítimo interesse (LGPD art. 7º, IX) para executar a análise solicitada por você e proteger a ferramenta contra abuso; e consentimento (art. 7º, I) para o monitoramento: ele só começa depois que você confirma pelo link enviado ao seu e-mail, e você pode cancelar a qualquer momento pelo link de cada mensagem.</p>
        </Section>

        <Section title="O que NÃO fazemos">
          <p>O scanner faz apenas requisições GET passivas à superfície pública do endereço que você informa — não coletamos dados de usuários do site analisado, não fazemos login, não executamos ataques. Não vendemos, alugamos nem compartilhamos dados pessoais com terceiros para marketing.</p>
        </Section>

        <Section title="Operadores (sub-processadores)">
          <p>O Fracta utiliza os seguintes operadores para prestar o serviço. Cada um trata dados em nome da PreviusIA sob contrato:</p>
          <ul className="list-disc space-y-2 pl-5">
            <li><span className="text-text">Cloudflare</span> — CDN/proxy e terminação TLS; todo tráfego passa pela borda da Cloudflare antes de chegar aos nossos servidores.</li>
            <li><span className="text-text">GitHub / Microsoft (GHCR)</span> — integração contínua (CI) e registro de imagem de contêiner.</li>
            <li><span className="text-text">Provedor de hospedagem (VPS)</span> — infraestrutura onde os dados são armazenados e o serviço é executado.</li>
            <li><span className="text-text">Resend</span> — envio dos e-mails do monitoramento (confirmação, boas-vindas e alertas). Recebe o seu e-mail e o conteúdo da mensagem, somente se você pediu o monitoramento.</li>
            <li><span className="text-text">Google (Google Analytics 4)</span> — medição de audiência, somente para quem aceitou os cookies de análise.</li>
          </ul>
        </Section>

        <Section title="Transferência internacional">
          <p>O fracta.pro opera atrás do <span className="text-text">Cloudflare</span> (CDN/proxy com infraestrutura nos EUA e globalmente) e utiliza <span className="text-text">GitHub / Microsoft (GHCR)</span> para integração contínua e registro de imagem. O endereço IP do visitante trafega pela borda da Cloudflare antes de chegar aos nossos servidores. Para quem pediu o monitoramento, o e-mail e o conteúdo da mensagem são enviados à <span className="text-text">Resend</span>, com servidores nos EUA. Para quem aceitou os cookies de análise, os dados de navegação também são enviados ao Google (Google Analytics), com servidores nos EUA.</p>
          <p>Esses fluxos configuram transferência internacional de dados. A hipótese legal aplicável é o <span className="text-text">art. 33 da LGPD</span>, com base em <span className="text-text">cláusulas-padrão contratuais (EU SCCs)</span> — já incorporadas automaticamente nos DPAs públicos da Cloudflare e do GitHub/Microsoft, ambos certificados com ISO 27001 e SOC 2.</p>
        </Section>

        <Section title="Retenção">
          <p>Relatórios de scan são mantidos por aproximadamente 90 dias e depois removidos automaticamente.</p>
          <p>Dados do monitoramento são mantidos enquanto a assinatura estiver ativa e apagados quando você cancela. Pedidos não confirmados são apagados cerca de 48 horas depois.</p>
          <p>E-mails da antiga lista de espera, encerrada, são apagados em até 1 ano da inscrição.</p>
          <p>Dados do Google Analytics ficam no Google pelo prazo de retenção configurado na propriedade; os cookies no seu navegador duram até 2 anos ou até você recusar nas Preferências de cookies.</p>
        </Section>

        <Section title="Seus direitos (LGPD art. 18)">
          <p>Você pode solicitar confirmação e acesso, correção, anonimização ou eliminação dos seus dados, portabilidade, e revogação do consentimento. Para exercer, escreva para <a href={`mailto:${PRIVACY_EMAIL}`} className="text-accent hover:underline">{PRIVACY_EMAIL}</a>.</p>
        </Section>

        <Section title="Encarregado (DPO) e contato">
          <p>Dúvidas ou solicitações sobre privacidade: <a href={`mailto:${PRIVACY_EMAIL}`} className="text-accent hover:underline">{PRIVACY_EMAIL}</a>.</p>
        </Section>
      </article>

      <Footer />
    </main>
  )
}
