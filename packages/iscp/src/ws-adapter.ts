/**
 * WebSocket seam: Node uses the `ws` package, React Native and modern Node
 * (>=22) expose a global WebSocket. The relay protocol authenticates in-band
 * (challenge/proof), so no headers are required and the browser-style
 * constructor surface is enough.
 */

export interface RawWebSocket {
  send(data: string): void;
  close(code?: number, reason?: string): void;
  onopen: ((event: unknown) => void) | null;
  onmessage: ((event: { data: unknown }) => void) | null;
  onerror: ((event: unknown) => void) | null;
  onclose: ((event: unknown) => void) | null;
  /**
   * Protocol-level control frames (RFC 6455 ping/pong), optional.
   *
   * The browser-style WebSocket (React Native, browsers, Node's global)
   * answers a peer's ping by itself and shows the application neither the
   * ping nor the pong, and it cannot send a ping. The `ws` package has both
   * members. RelayWsClient uses them when present to tell an idle connection
   * from a dead one.
   */
  ping?(): void;
  on?(event: 'ping' | 'pong', listener: () => void): unknown;
}

export type WebSocketFactory = (url: string) => RawWebSocket | Promise<RawWebSocket>;

/** Uses globalThis.WebSocket when present (RN, browser, Node >= 22), else the `ws` package. */
export const defaultWebSocketFactory: WebSocketFactory = async (url: string) => {
  const globalCtor = (globalThis as { WebSocket?: new (url: string) => RawWebSocket }).WebSocket;
  if (globalCtor) {
    return new globalCtor(url);
  }
  // The indirection keeps every bundler (React Native Metro, rollup/pkgroll's
  // dynamic-import analysis, vite) from trying to resolve `ws` statically;
  // the bare `import(variable)` form started failing pkgroll >= 2.15.
  const dynamicImport = new Function('specifier', 'return import(specifier)') as (specifier: string) => Promise<unknown>;
  const wsModule = (await dynamicImport('ws')) as { default: new (url: string) => RawWebSocket };
  return new wsModule.default(url);
};
