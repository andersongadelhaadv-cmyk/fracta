import { describe, expect, it } from 'vitest'
import { checkLgpdLite } from '../lgpd-lite.js'

// 2 MB é o teto de leitura. O scan roda no event loop do site: se uma página travar a
// análise, trava também quem está navegando.
const flood = (piece: string) => '<script>x()</script>' + piece.repeat(Math.ceil(2_000_000 / piece.length))
const spa = (html: string) => checkLgpdLite(html, [], 'x', 'r').some(f => f.description.includes('contêiner vazio'))

describe('HTML hostil não trava a análise', () => {
  it.each([
    '<div id=root ', '<div id=root>', '<div id=root> ', '<div id="app"></main>', '<div ', '<div>', '<section id=app x="',
    '<a href="x">', '<meta>', '<style>', '<!--', `<div id=root>${' '.repeat(999)}`, `<div ${'id=root'.repeat(40)}>`,
  ])('enchente de %s', (piece) => {
    for (const html of [flood(piece), flood(piece) + '>', flood(piece) + '</div>']) {
      const t = performance.now()
      checkLgpdLite(html, [], 'x', 'r')
      expect(performance.now() - t).toBeLessThan(1_000)
    }
  })
})

describe('contêiner vazio de SPA', () => {
  const js = '<script src="/a.js"></script>'
  it.each([
    `<div id="root"></div>${js}`,
    `<DIV class="a" id='app' data-x> \n </DIV>${js}`,
    `<main id=__next></main>${js}`,
    `<div class="casca"><div id="app"><div id="root"></div></div></div>${js}`,
    `<div class="${'a '.repeat(300)}" id="root"></div>${js}`,
    `<head><style>${'a{color:red}'.repeat(2_000)}</style></head><div id="root"></div>${js}`,
  ])('reconhece (caso %#)', html => expect(spa(html)).toBe(true))
  it.each([
    `<div id="root">oi</div>${js}`,
    `<div data-id="root"></div>${js}`,
    `<div id="rooted"></div>${js}`,
    `<div id="root"></main>${js}`,
    `<div id="root"${js}`,
  ])('não inventa (caso %#)', html => expect(spa(html)).toBe(false))
})
