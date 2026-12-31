#!/usr/bin/env node
// Example VENICE_SIWX_SIGNER_COMMAND for an EVM wallet on Base.
//
//   npm install viem        (in the folder that holds this script)
//   VENICE_SIWX_SIGNER_COMMAND = ["node", "/path/to/siwx-signer-evm.mjs", "/path/to/key-file"]
//
// The key file holds one 0x-prefixed private key; make it readable only by you (chmod 600).
// The MCP server runs this once per request and sees only the signed value printed here.
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { privateKeyToAccount } from 'viem/accounts'

const account = privateKeyToAccount(readFileSync(process.argv[2], 'utf8').trim())
const now = Date.now()

// The domain is fixed on purpose: this signature is a login, so sign it only for Venice.
const message = [
  'api.venice.ai wants you to sign in with your Ethereum account:',
  account.address,
  '',
  'Sign in to Venice AI',
  '',
  'URI: https://api.venice.ai',
  'Version: 1',
  'Chain ID: 8453',
  `Nonce: ${randomBytes(16).toString('hex')}`,
  `Issued At: ${new Date(now).toISOString()}`,
  `Expiration Time: ${new Date(now + 4 * 60_000).toISOString()}`,
].join('\n')

const signature = await account.signMessage({ message })
const payload = { address: account.address, message, signature, chainId: 'eip155:8453' }
process.stdout.write(Buffer.from(JSON.stringify(payload)).toString('base64'))
