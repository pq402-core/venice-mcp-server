import { after, before, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { createPublicKey, generateKeyPairSync, verify } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { setTimeout as sleep } from 'node:timers/promises'
import { verifyMessage } from 'viem'
import { generatePrivateKey, privateKeyToAccount } from 'viem/accounts'
import { loadConfig } from '../src/config.js'
import { formatToolError } from '../src/format.js'
import {
  MAX_CONCURRENT_SIGNERS,
  MAX_SIGNER_OUTPUT_BYTES,
  SiwxSignerError,
  parseSiwxSignerCommand,
  runSiwxSigner,
} from '../src/siwx-signer.js'
import { VeniceClient } from '../src/venice-client.js'
import { spawnMcp, type McpAuth } from './e2e/mcp-stdio-client.js'
import { startMockVenice, type MockVeniceServer } from './helpers/mock-venice-server.js'

const SECRET = 'secret-fixture-do-not-leak'
const TIMEOUT_MS = 10_000

let dir: string
before(() => {
  dir = mkdtempSync(join(tmpdir(), 'venice-siwx-signer-'))
})
after(() => rmSync(dir, { recursive: true, force: true }))

/** A command that runs `source` with Node. `out(value)` prints a value in the SIGN-IN-WITH-X form. */
function command(source: string, ...args: string[]): string[] {
  const out = `const out = (v) => process.stdout.write(btoa(JSON.stringify({ signature: 'fixture', ...v })) + '\\n');`
  return [process.execPath, '-e', `${out}${source}`, ...args]
}

const decode = (value: string) => JSON.parse(Buffer.from(value, 'base64').toString('utf8'))

describe('parseSiwxSignerCommand', () => {
  it('reads a JSON array and treats a blank value as unset', () => {
    assert.deepEqual(parseSiwxSignerCommand('["node", "/a b/signer.mjs", ""]'), ['node', '/a b/signer.mjs', ''])
    assert.equal(parseSiwxSignerCommand(undefined), undefined)
    assert.equal(parseSiwxSignerCommand('  '), undefined)
    const cfg = loadConfig({ VENICE_SIWX_SIGNER_COMMAND: '["signer"]', VENICE_SIWX_SIGNER_TIMEOUT_MS: '2500' })
    assert.deepEqual(cfg.siwxSignerCommand, ['signer'])
    assert.equal(cfg.siwxSignerTimeoutMs, 2500)
    assert.equal(loadConfig({}).siwxSignerCommand, undefined)
    assert.equal(loadConfig({}).siwxSignerTimeoutMs, 15_000)
  })

  it('rejects anything else without repeating it', () => {
    for (const value of [
      `node signer.mjs ${SECRET}`,
      `"${SECRET}"`,
      '[]',
      `["", "${SECRET}"]`,
      `["node", 1, "${SECRET}"]`,
      `["node", "${SECRET}\\u0000"]`,
    ]) {
      assert.throws(() => loadConfig({ VENICE_SIWX_SIGNER_COMMAND: value }), (err: Error) => {
        assert.match(err.message, /must be a JSON array of strings/)
        assert.doesNotMatch(`${err.stack} ${String(err.cause)}`, new RegExp(SECRET))
        return true
      })
    }
  })
})

describe('runSiwxSigner', () => {
  it('passes arguments literally, without a shell', async () => {
    const args = ['$HOME', '`id`', 'a b', '; exit 1', '&& exit 1', '*']
    const value = await runSiwxSigner(command('out({ args: process.argv.slice(1) })', ...args), TIMEOUT_MS)
    assert.deepEqual(decode(value).args, args)
  })

  it('keeps the server credentials and settings out of the command environment', async (t) => {
    const withheld = [
      'VENICE_API_KEY',
      'VENICE_SIWX_TOKEN',
      'VENICE_SIWX_SIGNER_COMMAND',
      'VENICE_MCP_AUTH_TOKEN',
      'VENICE_MCP_OAUTH_CLIENT_SECRET',
    ]
    const names = [...withheld, 'SIGNER_FIXTURE']
    const previous = names.map((name) => process.env[name])
    t.after(() => names.forEach((name, i) => {
      if (previous[i] === undefined) delete process.env[name]
      else process.env[name] = previous[i]
    }))
    for (const name of names) process.env[name] = 'fixture'
    const { env } = decode(await runSiwxSigner(command('out({ env: Object.keys(process.env) })'), TIMEOUT_MS))
    assert.deepEqual(names.filter((name) => env.includes(name)), ['SIGNER_FIXTURE'])
  })

  const failures: Array<[string, () => string[], RegExp, number?]> = [
    ['a non-zero exit', () => command(`console.log('${SECRET}'); console.error('${SECRET}'); process.exit(3)`), /exited with code 3/],
    ['a missing program', () => [join(dir, SECRET), SECRET], /could not be started \(ENOENT\)/],
    ['no output', () => command(''), /did not print a SIGN-IN-WITH-X value/],
    ['plain text', () => command(`console.log('${SECRET}')`), /did not print/],
    ['base64 that is not JSON', () => command(`console.log(btoa('${SECRET}'))`), /did not print/],
    ['JSON without a signature', () => command(`console.log(btoa(JSON.stringify({ key: '${SECRET}' })))`), /did not print/],
    ['two lines', () => command(`out({}); out({ key: '${SECRET}' })`), /did not print/],
    [
      'too much output',
      () => command(`process.stdout.write('${SECRET}'.repeat(${MAX_SIGNER_OUTPUT_BYTES})); setInterval(() => {}, 1000)`),
      /printed more than 16384 bytes/,
    ],
    ['a hang', () => command(`console.log('${SECRET}'); setInterval(() => {}, 1000)`), /timed out after 500 ms/, 500],
  ]
  for (const [name, build, reason, timeoutMs = TIMEOUT_MS] of failures) {
    it(`reports ${name} without the command, its arguments or its output`, async (t) => {
      const log = t.mock.method(console, 'error', () => {})
      await assert.rejects(runSiwxSigner(build(), timeoutMs), (err: unknown) => {
        assert.ok(err instanceof SiwxSignerError)
        const text = formatToolError(err)
        assert.match(text, reason)
        assert.match(text, /No request was sent to Venice/)
        assert.doesNotMatch(`${text} ${err.stack} ${String(err.cause)}`, new RegExp(SECRET))
        return true
      })
      assert.equal(log.mock.callCount(), 0)
    })
  }

  it('stops everything the command started when it times out', { skip: process.platform === 'win32' }, async () => {
    const beat = join(dir, 'beat')
    const child = `setInterval(() => require('fs').appendFileSync(${JSON.stringify(beat)}, '.'), 20)`
    const parent = `require('child_process').spawn(process.execPath, ['-e', ${JSON.stringify(child)}], { stdio: 'inherit' })`
    await assert.rejects(runSiwxSigner(command(parent), 1500), /timed out/)
    assert.ok(existsSync(beat), 'the grandchild ran')
    await sleep(100)
    const size = readFileSync(beat).length
    await sleep(300)
    assert.equal(readFileSync(beat).length, size)
  })

  it('limits how many commands run at once, and frees the slot after a failure', async () => {
    const running = mkdtempSync(join(dir, 'running-'))
    // Each run counts the marker files that exist while its own does.
    const source = `
      const fs = require('fs'), [dir, id] = process.argv.slice(1);
      fs.writeFileSync(dir + '/' + id, '');
      setTimeout(() => {
        const peak = fs.readdirSync(dir).length;
        fs.unlinkSync(dir + '/' + id);
        if (id % 3 === 0) process.exit(1);
        out({ peak });
      }, 200)`
    const runs = await Promise.allSettled(
      Array.from({ length: 10 }, (_, id) => runSiwxSigner(command(source, running, String(id)), TIMEOUT_MS)),
    )
    const peaks = runs.flatMap((run) => (run.status === 'fulfilled' ? [decode(run.value).peak] : []))
    assert.equal(peaks.length, 6)
    assert.ok(Math.max(...peaks) <= MAX_CONCURRENT_SIGNERS, `peak was ${Math.max(...peaks)}`)
    assert.deepEqual(readdirSync(running), [])
  })
})

describe('VeniceClient with a signer command', () => {
  let server: MockVeniceServer
  before(async () => {
    const echo = ({ headers }: { headers: Record<string, string> }) => ({
      siwx: headers['sign-in-with-x'],
      authorization: headers.authorization,
    })
    server = await startMockVenice([{ match: 'GET /*', reply: echo }, { match: 'POST /*', reply: echo }])
  })
  after(() => server.close())

  const fresh = () => command(`out({ nonce: require('crypto').randomUUID() })`)
  const client = (signer: string[], env: NodeJS.ProcessEnv = {}) =>
    new VeniceClient({
      ...loadConfig({ VENICE_SIWX_SIGNER_COMMAND: JSON.stringify(signer), ...env }),
      baseUrl: server.url,
    })
  const sent = () => server.calls.at(-1)!.headers

  it('signs again for every kind of request, instead of using the fixed token', async () => {
    const c = client(fresh(), { VENICE_SIWX_TOKEN: 'fixed' })
    const nonces = new Set<string>()
    for (const call of [
      () => c.post('/v1/chat/completions', {}),
      () => c.post('/v1/chat/completions', {}),
      () => c.get('/v1/x402/balance/0xabc', undefined, { auth: 'siwx' }),
      () => c.postMultipart('/v1/audio/transcriptions', new FormData()),
      () => c.postBinary('/v1/image/edit', { json: {} }),
      () => c.postMixed('/v1/video/retrieve', {}),
    ]) {
      await call()
      nonces.add(decode(sent()['sign-in-with-x']).nonce)
      assert.equal(sent().authorization, undefined)
    }
    assert.equal(nonces.size, 6)
  })

  it('runs only for wallet-only routes when an API key is set', async () => {
    const c = client(fresh(), { VENICE_API_KEY: 'vk_fixture' })
    await c.post('/v1/chat/completions', {})
    assert.equal(sent().authorization, 'Bearer vk_fixture')
    assert.equal(sent()['sign-in-with-x'], undefined)
    await c.get('/v1/x402/balance/0xabc', undefined, { auth: 'siwx' })
    assert.equal(sent().authorization, undefined)
    assert.equal(decode(sent()['sign-in-with-x']).signature, 'fixture')
  })

  it('does not run for auth-free or API-key-only routes', async () => {
    const c = client(command('process.exit(1)'))
    await c.post('/v1/x402/top-up', {}, undefined, { auth: 'none' })
    assert.equal(sent()['sign-in-with-x'], undefined)
    await assert.rejects(c.get('/v1/api_keys', undefined, { auth: 'apiKey' }), /VENICE_API_KEY is required/)
  })

  it('sends nothing to Venice when the command fails, and does not fall back to the fixed token', async () => {
    const c = client(command('process.exit(1)'), { VENICE_SIWX_TOKEN: 'fixed' })
    const calls = server.calls.length
    await assert.rejects(c.post('/v1/chat/completions', {}), SiwxSignerError)
    await assert.rejects(c.postMultipart('/v1/audio/transcriptions', new FormData()), SiwxSignerError)
    await assert.rejects(c.postBinary('/v1/image/edit', { json: {} }), SiwxSignerError)
    assert.equal(server.calls.length, calls)
  })
})

const SOLANA_MAINNET = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'

function base58Decode(text: string): Buffer {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  let n = 0n
  for (const char of text) n = n * 58n + BigInt(alphabet.indexOf(char))
  const hex = n.toString(16)
  const bytes = Buffer.from(hex.length % 2 ? `0${hex}` : hex, 'hex')
  return Buffer.concat([Buffer.alloc(/^1*/.exec(text)![0].length), bytes])
}

/** A local stand-in for Venice's documented wallet auth: real signatures, 5-minute age, single-use nonces. */
function startWalletVenice(): Promise<MockVeniceServer> {
  const used = new Set<string>()
  async function accepts(header: string, wallet: string): Promise<boolean> {
    const p = decode(header)
    const solana = p.type === 'ed25519'
    // Without a message, Venice rebuilds the signed text from the fields.
    const message: string = p.message ?? [
      `${p.domain} wants you to sign in with your Solana account:`, p.address, '', p.statement, '',
      `URI: ${p.uri}`, `Version: ${p.version}`, `Chain ID: ${SOLANA_MAINNET}`, `Nonce: ${p.nonce}`, `Issued At: ${p.issuedAt}`,
    ].join('\n')
    const field = (name: string) => new RegExp(`^${name}: (.+)$`, 'm').exec(message)?.[1] ?? ''
    const age = Date.now() - Date.parse(field('Issued At'))
    const nonce = field('Nonce')
    if (!message.startsWith(`api.venice.ai wants you to sign in with your ${solana ? 'Solana' : 'Ethereum'} account:\n${p.address}\n`)) return false
    // EVM addresses compare case-insensitively.
    if ((solana ? p.address : p.address.toLowerCase()) !== wallet || p.chainId !== (solana ? `solana:${SOLANA_MAINNET}` : 'eip155:8453')) return false
    if (field('Chain ID') !== (solana ? SOLANA_MAINNET : '8453')) return false
    if (!(age > -30_000 && age < 5 * 60_000) || !nonce || used.has(nonce)) return false
    const valid = solana
      ? verify(
          null,
          Buffer.from(message),
          createPublicKey({
            key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), base58Decode(p.address)]),
            format: 'der',
            type: 'spki',
          }),
          base58Decode(p.signature),
        )
      : await verifyMessage({ address: p.address, message, signature: p.signature })
    if (valid) used.add(nonce)
    return valid
  }
  return startMockVenice([{
    match: 'GET /v1/x402/balance/*',
    reply: async ({ path, headers }: { path: string; headers: Record<string, string> }) =>
      (await accepts(headers['sign-in-with-x'], path.split('/').at(-1)!))
        ? { balanceUsd: 1.5 }
        : { __status: 401, __body: { error: 'Invalid Sign-in-with-x signature' } },
  }])
}

describe('example signers over MCP stdio, with single-use sign-in messages', () => {
  const wallets = {
    evm() {
      const key = generatePrivateKey()
      return { keyFile: key, address: privateKeyToAccount(key).address as string }
    },
    solana() {
      const { privateKey, publicKey } = generateKeyPairSync('ed25519')
      const secret = privateKey.export({ format: 'der', type: 'pkcs8' }).subarray(-32)
      const pub = publicKey.export({ format: 'der', type: 'spki' }).subarray(-32)
      return { keyFile: JSON.stringify([...secret, ...pub]), address: undefined }
    },
  }

  for (const kind of ['evm', 'solana'] as const) {
    it(`${kind}: a fixed token works once, the signer command every time`, async (t) => {
      const venice = await startWalletVenice()
      t.after(() => venice.close())
      const { keyFile, address } = wallets[kind]()
      const file = join(dir, `${kind}-key`)
      writeFileSync(file, keyFile, { mode: 0o600 })
      const signer = [process.execPath, resolve(`examples/siwx-signer-${kind}.mjs`), file]
      const token = await runSiwxSigner(signer, TIMEOUT_MS)
      const wallet = address ?? decode(token).address

      async function threeCalls(auth: McpAuth) {
        const mcp = spawnMcp(auth, { VENICE_TEST_BASE_URL: venice.url })
        t.after(() => mcp.close())
        await mcp.initialize()
        const results = []
        for (let i = 0; i < 3; i++) results.push(await mcp.callTool('venice_x402_balance', { wallet_address: wallet }))
        return results
      }

      const fixed = await threeCalls({ mode: 'x402', siwxToken: token })
      assert.deepEqual(fixed.map((result) => result.isError === true), [false, true, true])
      assert.match(fixed[1].content[0].text, /accepts each wallet token once; VENICE_SIWX_SIGNER_COMMAND/)

      const signed = await threeCalls({ mode: 'x402', siwxSignerCommand: signer })
      assert.deepEqual(signed.map((result) => result.isError === true), [false, false, false])
      assert.match(signed[2].content[0].text, /1\.5/)
      assert.equal(venice.calls.length, 6)
    })
  }

  it('the server refuses to start with an invalid command, without printing it', async (t) => {
    const mcp = spawnMcp({ mode: 'x402', siwxSignerCommand: ['', SECRET] })
    t.after(() => mcp.close())
    await assert.rejects(mcp.initialize(), /MCP process closed/)
    assert.match(mcp.stderr(), /must be a JSON array of strings/)
    assert.doesNotMatch(mcp.stderr(), new RegExp(SECRET))
  })
})
