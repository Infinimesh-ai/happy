/**
 * RelayWsClient liveness against a real WebSocket server that behaves like a
 * relay which keeps the connection open after `drained` and then stays
 * silent. Control frames are a transport feature, so these tests use real
 * sockets rather than a double.
 */

import type { AddressInfo } from 'node:net';
import { afterEach, describe, expect, it } from 'vitest';
import WebSocket, { WebSocketServer } from 'ws';

import { createNobleProvider } from '../crypto/noble';
import { createDevice } from '../identity';
import type { RawWebSocket, WebSocketFactory } from '../ws-adapter';
import { RelayWsClient, type RelayWsBackoff } from './ws';

const provider = createNobleProvider();
const device = createDevice(provider, { domainId: 'local', deviceId: 'device-liveness' });

const wsPackageFactory: WebSocketFactory = (url) => new WebSocket(url) as unknown as RawWebSocket;
const globalWebSocket = (globalThis as { WebSocket?: new (url: string) => RawWebSocket }).WebSocket;

interface HoldOpenRelay {
  url: string;
  /** Connections that completed the challenge/proof exchange. */
  readyConnections: number;
  /** Pings the relay received from clients. */
  clientPings: number;
  /** Pongs the relay received in answer to its own pings. */
  clientPongs: number;
  close(): Promise<void>;
}

async function startHoldOpenRelay(opts: { pingEveryMs?: number; autoPong?: boolean }): Promise<HoldOpenRelay> {
  const server = new WebSocketServer({ port: 0, host: '127.0.0.1', autoPong: opts.autoPong ?? true });
  await new Promise<void>((resolve) => server.once('listening', () => resolve()));
  const timers = new Set<ReturnType<typeof setInterval>>();
  const relay: HoldOpenRelay = {
    url: `ws://127.0.0.1:${(server.address() as AddressInfo).port}`,
    readyConnections: 0,
    clientPings: 0,
    clientPongs: 0,
    close: async () => {
      for (const timer of timers) clearInterval(timer);
      for (const socket of server.clients) socket.terminate();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
  server.on('connection', (socket) => {
    socket.on('error', () => {});
    socket.on('ping', () => {
      relay.clientPings += 1;
    });
    socket.on('pong', () => {
      relay.clientPongs += 1;
    });
    socket.send(JSON.stringify({ state: 'challenge', challenge: 'challenge-1' }));
    socket.once('message', () => {
      // Device proof received: READY, nothing queued, then hold the
      // connection open without sending another message.
      relay.readyConnections += 1;
      socket.send(JSON.stringify({ state: 'ready' }));
      socket.send(JSON.stringify({ state: 'drained', delivered: 0 }));
      if (opts.pingEveryMs !== undefined) {
        const timer = setInterval(() => {
          if (socket.readyState === WebSocket.OPEN) socket.ping();
        }, opts.pingEveryMs);
        timers.add(timer);
        socket.once('close', () => {
          clearInterval(timer);
          timers.delete(timer);
        });
      }
    });
  });
  return relay;
}

function startClient(relay: HoldOpenRelay, wsFactory: WebSocketFactory, backoff: Partial<RelayWsBackoff>): RelayWsClient {
  const client = new RelayWsClient({
    websocketUrl: relay.url,
    relayId: 'relay-liveness',
    device,
    provider,
    wsFactory,
    backoff: { pollIntervalMs: 20, initialDelayMs: 20, maxDelayMs: 50, jitter: 0, ...backoff },
    onEnvelope: () => {},
  });
  client.start();
  return client;
}

async function waitFor(predicate: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (!predicate()) {
    if (Date.now() > deadline) throw new Error(`timed out waiting for ${what}`);
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
}

const sleep = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** Several idle timeouts long, so a watchdog that trips shows up as reconnects. */
const IDLE_TIMEOUT_MS = 250;
const OBSERVE_MS = 1_200;

describe('RelayWsClient liveness on a relay that holds the connection open', () => {
  let relay: HoldOpenRelay | undefined;
  let client: RelayWsClient | undefined;

  afterEach(async () => {
    client?.stop();
    client = undefined;
    await relay?.close();
    relay = undefined;
  });

  it('keeps an idle connection when the relay pings it (socket reports control frames)', async () => {
    relay = await startHoldOpenRelay({ pingEveryMs: 50 });
    client = startClient(relay, wsPackageFactory, { idleTimeoutMs: IDLE_TIMEOUT_MS, keepaliveIntervalMs: 0 });
    await waitFor(() => client!.currentState === 'READY', 2_000, 'READY');
    await sleep(OBSERVE_MS);

    expect(relay.readyConnections).toBe(1);
    expect(client.currentState).toBe('READY');
    // The relay's pings were answered, and the client sent none of its own.
    expect(relay.clientPongs).toBeGreaterThan(5);
    expect(relay.clientPings).toBe(0);
  });

  it('keeps an idle connection with its own pings when the relay sends nothing', async () => {
    relay = await startHoldOpenRelay({});
    client = startClient(relay, wsPackageFactory, { idleTimeoutMs: IDLE_TIMEOUT_MS, keepaliveIntervalMs: 50 });
    await waitFor(() => client!.currentState === 'READY', 2_000, 'READY');
    await sleep(OBSERVE_MS);

    expect(relay.readyConnections).toBe(1);
    expect(client.currentState).toBe('READY');
    expect(relay.clientPings).toBeGreaterThan(5);
  });

  it('still abandons a connection whose peer answers nothing', async () => {
    // The relay neither sends messages nor answers pings: indistinguishable
    // from a dead peer, which is what the watchdog is for.
    relay = await startHoldOpenRelay({ autoPong: false });
    client = startClient(relay, wsPackageFactory, { idleTimeoutMs: IDLE_TIMEOUT_MS, keepaliveIntervalMs: 50 });
    await waitFor(() => relay!.readyConnections >= 3, 5_000, 'repeated reconnects');

    expect(relay.clientPings).toBeGreaterThan(0);
  });

  it('stops pinging once stopped', async () => {
    relay = await startHoldOpenRelay({});
    client = startClient(relay, wsPackageFactory, { idleTimeoutMs: IDLE_TIMEOUT_MS, keepaliveIntervalMs: 20 });
    await waitFor(() => relay!.clientPings >= 3, 2_000, 'keepalive pings');
    client.stop();
    await sleep(100);
    const afterStop = relay.clientPings;
    await sleep(200);

    expect(relay.clientPings).toBe(afterStop);
    expect(client.currentState).toBe('CLOSED');
  });

  // The browser-style WebSocket answers pings itself but hides them, so the
  // watchdog cannot see that the connection is alive. This pins down why a
  // long-lived Node client should pass a `ws` socket.
  it.skipIf(globalWebSocket === undefined)(
    'answers relay pings on the global WebSocket but still re-establishes the idle connection',
    async () => {
      relay = await startHoldOpenRelay({ pingEveryMs: 50 });
      client = startClient(relay, (url) => new globalWebSocket!(url), { idleTimeoutMs: IDLE_TIMEOUT_MS, keepaliveIntervalMs: 50 });
      await waitFor(() => relay!.readyConnections >= 3, 5_000, 'repeated reconnects');

      expect(relay.clientPongs).toBeGreaterThan(5);
      expect(relay.clientPings).toBe(0);
    },
  );
});
