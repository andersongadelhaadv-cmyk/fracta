import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterEach, expect, it, vi } from 'vitest'
import { createSafeClient } from '../safe-fetch.js'

afterEach(() => { vi.unstubAllGlobals() })

/**
 * O `fetch` global usa o undici embutido no Node. No Node 26 ele recusa o nosso Agent e todo
 * site saía "inconclusivo". O cliente endurecido tem de usar o `fetch` que veio com o Agent.
 */
it('não depende do fetch global do Node', async () => {
  const server = createServer((_q, r) => { r.end('oi') }).listen(0, '127.0.0.1')
  await new Promise((r) => server.once('listening', r))
  const globalFetch = vi.fn(async () => { throw new Error('fetch global usado') })
  vi.stubGlobal('fetch', globalFetch)
  try {
    const port = (server.address() as AddressInfo).port
    const res = await createSafeClient(true)(`http://127.0.0.1:${port}`).request('/')
    expect(res.raw).toBe('oi')
    expect(globalFetch).not.toHaveBeenCalled()
  } finally {
    server.close()
  }
})
