---
title: "Transferência internacional de dados na LGPD: o gap silencioso de quase todo SaaS"
seoTitle: "Transferência internacional de dados na LGPD"
description: "Quase todo SaaS brasileiro faz transferência internacional de dados sem saber. Veja o que o Art. 33 exige, o que mudou para a União Europeia em 2026 e como fechar esse gap."
slug: "transferencia-internacional-dados-lgpd"
date: "2026-06-30"
updated: "2026-12-25"
author: "Anderson Gadelha"
tags: ["lgpd", "transferência internacional", "saas"]
keyword: "transferência internacional de dados lgpd"
---

Se você tem um SaaS no Brasil, há uma probabilidade altíssima de você estar fazendo **transferência internacional de dados** agora, neste exato segundo, e de não ter declarado isso em lugar nenhum. Não é negligência rara: é o padrão. A stack típica de qualquer produto digital brasileiro — nuvem, e-mail, autenticação, pagamento, IA, observabilidade — é montada sobre fornecedores globais. E a LGPD trata esse fluxo de dados para fora do país como uma categoria própria, com regras próprias, que a maioria simplesmente ignora porque acredita numa frase que parece segura: *"nossos dados ficam no Brasil"*.

Na maior parte das vezes, essa frase é falsa. E quando é verdadeira, ainda assim costuma não fechar a conta jurídica. Este é o gap silencioso mais comum que vejo em adequação de SaaS — silencioso porque não dá erro, não trava deploy, não aparece no dashboard. Ele só existe no dia em que alguém pergunta, ou no dia em que dá problema.

## Por que quase todo SaaS brasileiro faz transferência internacional

Transferência internacional de dados, na LGPD, é qualquer operação em que dados pessoais saem do território nacional para tratamento por uma entidade situada em outro país. O ponto que pega quase todo mundo: **não importa só onde o dado fica armazenado fisicamente; importa quem trata, de onde, e com qual alcance de acesso.**

Veja onde isso aparece sem você perceber:

- **AWS, Google Cloud, Azure — mesmo em região "São Paulo".** Você pode hospedar tudo em `sa-east-1` e ainda assim haver acesso administrativo, suporte global, logs, e fluxos operacionais que atravessam fronteiras. A localização do datacenter não encerra o debate quando o provedor é uma multinacional com governança global.
- **Google Workspace e Microsoft 365.** Seu e-mail corporativo, seus documentos, seus calendários. Dados pessoais de clientes e funcionários trafegando por infraestrutura global americana.
- **Vercel, Cloudflare, e qualquer CDN.** Edge espalhado pelo planeta. É literalmente o produto deles distribuir o processamento geograficamente.
- **OpenAI, Anthropic e provedores de IA.** Se o seu produto manda qualquer texto de usuário para uma API de LLM, esse conteúdo — que muitas vezes contém dado pessoal — vai para fora.
- **Stripe e gateways internacionais.** Dados de pagamento e identificação processados no exterior.
- **Sentry, Datadog, PostHog, Mixpanel, Intercom, e o resto da prateleira de SaaS-para-SaaS.** Observabilidade, analytics, suporte. Cada um é um destinatário a mais.

O detalhe perverso é que cada uma dessas ferramentas, isolada, parece banal. Ninguém liga um Sentry pensando "estou fazendo transferência internacional de dados pessoais". Mas a soma da stack é exatamente isso, e a LGPD não dá desconto por intenção.

## O que a LGPD realmente exige

A transferência internacional não é proibida. Ela é **condicionada**. O artigo central é o Art. 33:

> **Art. 33.** A transferência internacional de dados pessoais somente é permitida nos seguintes casos: (...)

E ele lista as hipóteses. As que importam para a vida real de um SaaS são:

- **País ou organismo internacional com grau de proteção adequado** ao previsto na LGPD — o reconhecimento de que o destino oferece proteção equivalente. Desde janeiro de 2026, a União Europeia tem esse reconhecimento.
- **Cláusulas-padrão contratuais** — quando o contrato incorpora o texto aprovado pela ANPD, sem alteração.
- **Cláusulas contratuais específicas**, **normas corporativas globais** ou **selos/certificados** regularmente emitidos.
- **Consentimento específico e destacado** do titular para aquela transferência, com informação prévia sobre seu caráter internacional.
- Hipóteses ligadas a **execução de contrato**, cooperação jurídica internacional, proteção da vida, política pública, entre outras situações pontuais.

O grau de proteção adequado e as garantias por cláusulas estão tratados nos artigos seguintes:

> **Art. 34.** O nível de proteção de dados do país estrangeiro ou do organismo internacional (...) será avaliado pela autoridade nacional (...)

> **Art. 35.** A definição do conteúdo de cláusulas-padrão contratuais (...) para fins de transferência internacional de dados será realizada pela autoridade nacional (...)

Ou seja: a própria LGPD já previa, desde o texto original, que a ANPD definiria o conteúdo das **cláusulas-padrão contratuais**. E foi exatamente isso que aconteceu.

### Cláusulas-padrão: o prazo já passou

A [Resolução CD/ANPD nº 19/2024](https://www.gov.br/anpd/pt-br/assuntos/assuntos-internacionais/transferencia-internacional-de-dados/international-affairs) aprovou o Regulamento de Transferência Internacional de Dados e o modelo brasileiro de cláusulas-padrão contratuais. Dois pontos importam para quem tem SaaS:

- **O texto entra inteiro, sem alteração.** Você pode juntá-lo a um contrato maior, mas não reescrever as cláusulas.
- **O prazo para incorporá-las terminou em [23 de agosto de 2025](https://www.mayerbrown.com/pt/insights/publications/2025/08/end-of-grace-period-implementation-of-brazils-standard-contractual-clauses-in-international-transfers-of-personal-data).** Se você se apoia nessa hipótese e ainda não atualizou os contratos, está atrasado.

### União Europeia: o que mudou em 2026

A [Resolução CD/ANPD nº 32, de 26 de janeiro de 2026](https://www.gov.br/anpd/pt-br/centrais-de-conteudo/outros-documentos-e-publicacoes-institucionais/resolucao-no-32-decisao-de-adequacao-uniao-europeia-em-lingua-inglesa.pdf), reconheceu que a União Europeia oferece grau de proteção adequado. O reconhecimento alcança também Islândia, Liechtenstein e Noruega. No mesmo dia, a Comissão Europeia [reconheceu o Brasil](https://www.bakermckenzie.com/en/insight/publications/2026/01/brazil-and-european-union-mutual-data-protection-adequacy-decision).

Na prática, enviar dados pessoais a um fornecedor nesses países pode se apoiar no Art. 33, I, sem cláusulas-padrão. Três cuidados:

- **Vale para o destino, não para a marca.** Um fornecedor americano com data center em Frankfurt pode ter equipe e matriz com acesso a partir dos Estados Unidos. Avalie se esse acesso precisa de outra hipótese.
- **Os Estados Unidos não estão nessa decisão.** E é lá que fica boa parte da stack de um SaaS.
- **O resto da LGPD continua valendo:** base legal, transparência, contrato com o operador e segurança. Transferências só para segurança pública, defesa nacional, segurança do Estado ou investigação criminal [ficaram de fora](https://www.migalhas.com.br/depeso/449428/brasil-e-uniao-europeia-reconhecem-protecao-mutua-de-dados-pessoais).

A decisão será reavaliada em até quatro anos. Este texto é informativo e não substitui a análise de um advogado sobre o seu caso.

## O erro clássico: negar que existe transferência

O gap quase nunca nasce de má-fé. Ele nasce de uma negação confortável. As três frases que mais vejo:

1. **"Nossos dados ficam no Brasil."** Quando o fornecedor é uma multinacional, isso raramente é tecnicamente verdadeiro e quase nunca é juridicamente suficiente. Acesso administrativo global, suporte, replicação e roteamento de borda atravessam a fronteira mesmo com armazenamento local.
2. **"A gente só usa serviço grande e conhecido, então está coberto."** O fornecedor ser sério ajuda — ele provavelmente oferece DPA e cláusulas decentes. Mas a obrigação de **ancorar a transferência numa hipótese do Art. 33 e declarar isso** é sua, controlador, não dele.
3. **"Não tem dado sensível, então tanto faz."** A LGPD regula a transferência de *dado pessoal*, não só de dado sensível. Nome, e-mail e IP de usuário já bastam para o regime se aplicar.

Negar a transferência não a faz desaparecer. Só faz você ficar sem base legal para algo que está acontecendo de qualquer jeito.

## O que fazer na prática

A boa notícia: fechar esse gap é trabalho metódico, não heroico. Quatro passos.

### 1. Mapeie a stack, fornecedor por fornecedor

Liste todo serviço que toca dado pessoal — nuvem, e-mail, auth, pagamento, IA, analytics, suporte, e-mail transacional. Para cada um, responda: onde fica a entidade que trata? há acesso ou processamento fora do Brasil? O resultado é o seu inventário de transferências.

### 2. Ancore cada transferência numa hipótese do Art. 33

Separe por destino. Para a União Europeia, a âncora pode ser o **grau de proteção adequado** (Art. 33, I). Para os Estados Unidos e outros países sem esse reconhecimento, o caminho mais comum são as **cláusulas-padrão contratuais** da ANPD. Para fluxos muito específicos, pode ser execução de contrato. Registre qual hipótese sustenta cada item do inventário.

### 3. Garanta o DPA / as cláusulas com cada fornecedor

Os grandes (AWS, Google, Microsoft, Stripe, OpenAI, Anthropic, Cloudflare) costumam oferecer Data Processing Addendum. Você precisa **aceitar/assinar** e arquivar. E confira se o documento traz as cláusulas **brasileiras**: as cláusulas-padrão europeias, sozinhas, não são as da ANPD.

### 4. Declare a transferência na política de privacidade

Esse é o passo que quase ninguém dá. Sua política precisa dizer, de forma clara, que há transferência internacional, para quais categorias de fornecedores, com que finalidade e ancorada em qual hipótese legal. Transparência é o que transforma um fluxo "silencioso" num tratamento legítimo.

Se você usa cláusulas-padrão, há mais uma obrigação: o regulamento da ANPD pede um [documento em linguagem simples sobre a transferência na página do controlador](https://painel-website.opiceblum.com.br/uploads/Opice_Blum_Resolucao_n_19_da_ANPD_Transferencia_Internacional_de_Dados_a874bedafe.pdf). Ele pode ser uma página própria ou parte da política. Confira no texto da Resolução nº 19/2024 os itens que precisam constar.

## Tabela: ferramentas comuns e por que caracterizam transferência

| Ferramenta / categoria | Por que caracteriza transferência internacional |
| --- | --- |
| AWS / GCP / Azure (mesmo região BR) | Provedor multinacional; acesso administrativo, suporte e operações globais atravessam a fronteira |
| Google Workspace / Microsoft 365 | E-mail, documentos e identidades em infraestrutura global americana |
| Vercel / Cloudflare / CDNs | Processamento em edge distribuído por vários países por design |
| OpenAI / Anthropic / APIs de IA | Texto do usuário (com dado pessoal) enviado para tratamento no exterior |
| Stripe / gateways internacionais | Dados de pagamento e identificação processados fora do Brasil |
| Sentry / Datadog / PostHog / Mixpanel | Logs, eventos e analytics contendo identificadores enviados a servidores estrangeiros |
| Intercom / Zendesk / suporte SaaS | Conteúdo de conversas e dados de contato de clientes hospedados no exterior |

Se você usa três linhas dessa tabela — e quase todo mundo usa —, você faz transferência internacional. A pergunta não é *se*, é *com qual base legal e qual transparência*.

## Onde o Fracta entra

O **Fracta** é um scanner web passivo, gratuito, sem cadastro, que dá uma nota de A a F na hora. Ele não substitui o trabalho de inventário acima, mas faz o **primeiro raio-x**: detecta passivamente os sinais que denunciam o problema — se há política de privacidade linkada e acessível, quais **rastreadores e scripts de terceiros** carregam na sua página (muitos deles estrangeiros), e outros indícios de tratamento que você talvez não tenha mapeado. É o jeito mais rápido de descobrir, em segundos, que aquele "nossos dados ficam no Brasil" não condiz com o que o navegador do seu usuário realmente carrega.

O que ele **não** faz é dizer se você está em conformidade. Um scanner de fora não vê contratos, bases legais nem o que acontece no seu backend.

A detecção passiva mostra os sinais. A adequação completa — o inventário fornecedor por fornecedor, a ancoragem no Art. 33, as cláusulas e a política — é o passo seguinte, e depende de gente, não de scanner.

**Comece pelo raio-x gratuito agora em [fracta.pro](https://fracta.pro).** Rode o scanner no seu domínio, veja sua nota, e descubra se o gap silencioso da transferência internacional já está dando sinal na sua página — antes que alguém pergunte.
