/**
 * Asks an external command for a fresh SIGN-IN-WITH-X value.
 *
 * Venice accepts each signed message once, so wallet mode needs a new one per
 * request. The key stays with the command: this process sees only the signed
 * value. The operator fixes the program and its arguments at startup, there is
 * no shell, and nothing from a tool call reaches the command.
 */
import { spawn } from 'node:child_process'

/** Signer processes allowed at once; further requests wait for a slot. */
export const MAX_CONCURRENT_SIGNERS = 4
export const MAX_SIGNER_OUTPUT_BYTES = 16 * 1024

const ownGroup = process.platform !== 'win32'

/** The message never contains the command, its arguments or its output, because any of them can hold a secret. */
export class SiwxSignerError extends Error {
  constructor(reason: string) {
    super(`The SIWX signer command ${reason}. No request was sent to Venice.`)
    this.name = 'SiwxSignerError'
  }
}

/** Parse VENICE_SIWX_SIGNER_COMMAND, a JSON array such as `["node", "/path/signer.mjs"]`. */
export function parseSiwxSignerCommand(value: string | undefined): string[] | undefined {
  if (!value?.trim()) return undefined
  let parsed: unknown
  try {
    parsed = JSON.parse(value)
  } catch {
    // Reported below. JSON.parse quotes its input, so its own message is dropped.
  }
  if (!Array.isArray(parsed) || !parsed[0] || !parsed.every((part) => typeof part === 'string' && !part.includes('\0'))) {
    throw new Error(
      'VENICE_SIWX_SIGNER_COMMAND must be a JSON array of strings: the program, then its arguments, ' +
        'such as ["node", "/path/to/signer.mjs"]. It is not run through a shell.',
    )
  }
  return parsed
}

let active = 0
const waiting: Array<() => void> = []

/** Run the command once and return the SIGN-IN-WITH-X value it printed. */
export async function runSiwxSigner(command: string[], timeoutMs: number): Promise<string> {
  if (active >= MAX_CONCURRENT_SIGNERS) await new Promise<void>((resolve) => waiting.push(resolve))
  else active++
  try {
    return readSiwxValue(await runOnce(command, timeoutMs))
  } finally {
    // Hand the slot to the next request, or free it.
    const next = waiting.shift()
    if (next) next()
    else active--
  }
}

function runOnce([program, ...args]: string[], timeoutMs: number): Promise<string> {
  return new Promise((resolve, reject) => {
    // The Venice credentials and this server's own settings are not the signer's business.
    const env = Object.fromEntries(
      Object.entries(process.env).filter(
        ([name]) => !/^VENICE_(API_KEY|SIWX_TOKEN|SIWX_SIGNER_COMMAND|MCP_.*)$/i.test(name),
      ),
    )
    // stderr is discarded: it may hold secrets, and in HTTP mode errors reach remote callers.
    // A process group of its own lets a timeout also stop whatever the signer started.
    const child = spawn(program, args, {
      shell: false,
      detached: ownGroup,
      env,
      stdio: ['ignore', 'pipe', 'ignore'],
      windowsHide: true,
    })

    const stop = (reason: string) => {
      clearTimeout(timer)
      try {
        if (ownGroup && child.pid) process.kill(-child.pid, 'SIGKILL')
        else child.kill('SIGKILL')
      } catch {
        // Already gone.
      }
      child.stdout.destroy()
      reject(new SiwxSignerError(reason))
    }
    const timer = setTimeout(() => stop(`timed out after ${timeoutMs} ms`), timeoutMs)

    const chunks: Buffer[] = []
    let bytes = 0
    child.stdout.on('data', (chunk: Buffer) => {
      bytes += chunk.byteLength
      if (bytes > MAX_SIGNER_OUTPUT_BYTES) stop(`printed more than ${MAX_SIGNER_OUTPUT_BYTES} bytes`)
      else chunks.push(chunk)
    })
    child.on('error', (err: NodeJS.ErrnoException) => {
      clearTimeout(timer)
      reject(new SiwxSignerError(`could not be started (${err.code ?? 'unknown error'})`))
    })
    child.on('close', (code, signal) => {
      clearTimeout(timer)
      if (code === 0) resolve(Buffer.concat(chunks).toString('utf8'))
      else reject(new SiwxSignerError(signal ? `was stopped by ${signal}` : `exited with code ${code}`))
    })
  })
}

/** Accept only a base64 JSON object with a signature, so a mistake (a usage text, a key) is never sent on. */
function readSiwxValue(output: string): string {
  const value = output.trim()
  try {
    if (/^[A-Za-z0-9+/_-]+={0,2}$/.test(value)) {
      const payload = JSON.parse(Buffer.from(value, 'base64').toString('utf8'))
      if (typeof payload?.signature === 'string') return value
    }
  } catch {
    // Reported below, without the output.
  }
  throw new SiwxSignerError('did not print a SIGN-IN-WITH-X value (base64 JSON with a signature)')
}
