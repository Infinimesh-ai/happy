/**
 * Relay WebSocket for the daemon.
 *
 * The daemon always uses the `ws` package rather than Node's global
 * WebSocket. Both answer a relay's ping on their own, but only `ws` shows
 * ping/pong frames to the application and can send a ping. RelayWsClient
 * needs that to tell an idle relay connection from a dead one: with the
 * global WebSocket a healthy connection to a relay that holds it open looks
 * silent, and the watchdog re-establishes it every idle timeout.
 */

import WebSocket from 'ws'

import type { RawWebSocket, WebSocketFactory } from '@slopus/iscp'

export const daemonRelayWebSocketFactory: WebSocketFactory = (url) => {
  const socket = new WebSocket(url)
  // `ws` is an EventEmitter: an 'error' with no listener throws. The client
  // assigns onerror once it adopts the socket, but it can also close a socket
  // it never adopted (stop() while connecting), which makes `ws` emit one.
  socket.on('error', () => { })
  // Structurally a RawWebSocket (onopen/onmessage/onerror/onclose, send,
  // close, ping, on); only the event parameter types differ.
  return socket as unknown as RawWebSocket
}
