/**
 * The daemon's relay socket: a `ws` socket that reports ping/pong frames and
 * can be closed at any point without an unhandled 'error' event.
 */

import type { AddressInfo } from 'node:net'
import { afterEach, describe, expect, it } from 'vitest'
import { WebSocketServer } from 'ws'

import { daemonRelayWebSocketFactory } from '@/iscp/relaySocket'

describe('daemonRelayWebSocketFactory', () => {
  let server: WebSocketServer | undefined

  afterEach(async () => {
    for (const socket of server?.clients ?? []) socket.terminate()
    await new Promise<void>((resolve) => (server ? server.close(() => resolve()) : resolve()))
    server = undefined
  })

  async function listen(): Promise<string> {
    server = new WebSocketServer({ port: 0, host: '127.0.0.1' })
    await new Promise<void>((resolve) => server!.once('listening', () => resolve()))
    return `ws://127.0.0.1:${(server.address() as AddressInfo).port}`
  }

  it('reports the relay\'s pings and gets pongs for its own', async () => {
    const url = await listen()
    let serverSawPing = false
    server!.on('connection', (socket) => {
      socket.on('ping', () => { serverSawPing = true })
      socket.ping()
    })
    const socket = await daemonRelayWebSocketFactory(url)
    const seen = { ping: 0, pong: 0 }
    socket.on?.('ping', () => { seen.ping += 1 })
    socket.on?.('pong', () => { seen.pong += 1 })
    await new Promise<void>((resolve) => { socket.onopen = () => resolve() })
    socket.ping?.()

    const deadline = Date.now() + 2_000
    while ((seen.ping === 0 || seen.pong === 0) && Date.now() < deadline) {
      await new Promise((resolve) => setTimeout(resolve, 10))
    }
    expect(seen).toEqual({ ping: 1, pong: 1 })
    expect(serverSawPing).toBe(true)
    socket.close()
  })

  it('can be closed before it connects, with no handlers attached', async () => {
    const url = await listen()
    // RelayWsClient does exactly this when stop() lands while it is still
    // connecting. `ws` then emits 'error'; without a listener that throws,
    // which vitest reports as an unhandled error and fails the run.
    const socket = await daemonRelayWebSocketFactory(url)
    socket.close()
    await new Promise((resolve) => setTimeout(resolve, 100))
    expect(server!.clients.size).toBe(0)
  })
})
