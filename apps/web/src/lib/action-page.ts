/**
 * Página mínima dos links de e-mail (confirmar/cancelar). O GET só mostra o botão e o POST
 * efetiva: antivírus e pré-visualização de e-mail abrem links sozinhos e não podem
 * confirmar nem cancelar nada em nome do usuário. Texto fixo: nada do request entra no HTML.
 */
export function actionPage(opts: { title: string; message: string; button?: string; status?: number }): Response {
  // O form sem `action` envia para a própria URL, que já leva o token.
  const form = opts.button ? `<form method="post"><button>${opts.button}</button></form>` : ''
  const html = `<!doctype html><html lang="pt-BR"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>${opts.title} — Fracta</title>
<style>body{margin:0;background:#0a0b0d;color:#e7e9ec;font-family:ui-sans-serif,system-ui,sans-serif;display:grid;place-items:center;min-height:100vh}
main{max-width:460px;padding:32px;text-align:center}h1{font-size:20px}p{color:#8b9299;line-height:1.6}a,.m{color:#3ad6cf}.m{font-family:ui-monospace,monospace}
button{background:#111317;color:#3ad6cf;border:1px solid #3ad6cf;border-radius:6px;padding:12px 20px;font-size:15px;cursor:pointer}</style></head>
<body><main><p class="m">❯ fracta</p><h1>${opts.title}</h1><p>${opts.message}</p>${form}<p><a href="/">voltar ao fracta.pro</a></p></main></body></html>`
  return new Response(html, {
    status: opts.status ?? 200,
    headers: {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'referrer-policy': 'no-referrer', // a URL leva o token
      'x-robots-tag': 'noindex',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors 'none'",
    },
  })
}
