#!/usr/bin/env node
// Example VENICE_SIWX_SIGNER_COMMAND for a Solana wallet. No dependencies.
//
//   VENICE_SIWX_SIGNER_COMMAND = ["node", "/path/to/siwx-signer-solana.mjs", "/path/to/keypair.json"]
//
// The key file is the one `solana-keygen new` writes; make it readable only by you (chmod 600).
// The MCP server runs this once per request and sees only the signed value printed here.
import { createPrivateKey, createPublicKey, randomBytes, sign } from 'node:crypto'
import { readFileSync } from 'node:fs'

const SOLANA_MAINNET = '5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp'

function base58(bytes) {
  const alphabet = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'
  let text = ''
  for (let n = BigInt(`0x${bytes.toString('hex')}`); n > 0n; n /= 58n) text = alphabet[Number(n % 58n)] + text
  for (let i = 0; bytes[i] === 0; i++) text = `1${text}`
  return text
}

// 64 bytes: the Ed25519 secret, then the public key. Node takes the secret in PKCS #8 form.
const keypair = Buffer.from(JSON.parse(readFileSync(process.argv[2], 'utf8')))
const pkcs8 = Buffer.concat([Buffer.from('302e020100300506032b657004220420', 'hex'), keypair.subarray(0, 32)])
const privateKey = createPrivateKey({ key: pkcs8, format: 'der', type: 'pkcs8' })
const publicKey = createPublicKey(privateKey).export({ format: 'der', type: 'spki' }).subarray(-32)
if (keypair.length !== 64 || !publicKey.equals(keypair.subarray(32))) throw new Error('Not a Solana keypair file')

// The domain is fixed on purpose: this signature is a login, so sign it only for Venice.
const fields = {
  domain: 'api.venice.ai',
  address: base58(publicKey),
  statement: 'Sign in to Venice AI',
  uri: 'https://api.venice.ai',
  version: '1',
  nonce: randomBytes(16).toString('hex'),
  issuedAt: new Date().toISOString(),
}
const message = [
  `${fields.domain} wants you to sign in with your Solana account:`,
  fields.address,
  '',
  fields.statement,
  '',
  `URI: ${fields.uri}`,
  `Version: ${fields.version}`,
  `Chain ID: ${SOLANA_MAINNET}`,
  `Nonce: ${fields.nonce}`,
  `Issued At: ${fields.issuedAt}`,
].join('\n')

// Venice rebuilds the message from the fields, so it is not sent itself.
const signature = base58(sign(null, Buffer.from(message), privateKey))
const payload = { ...fields, chainId: `solana:${SOLANA_MAINNET}`, type: 'ed25519', signature }
process.stdout.write(Buffer.from(JSON.stringify(payload)).toString('base64'))
