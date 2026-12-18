import { afterEach, describe, expect, it } from "vitest";
import {
  MemoryStorage,
  PyOidcAuthClient,
  ServerManagedStorage,
  type AuthEvent,
  type TokenStorage,
} from "../src/index.js";
import {
  accessOnlyResponse,
  fetchView,
  jsonRes,
  makeJwt,
  stored,
  tokenResponse,
} from "./helpers.js";

const NOW = Math.floor(Date.now() / 1000);
const BASE = "https://api.test/auth";
const API = "https://api.test/data";
const MINT = "https://api.test/mint";
const clients: PyOidcAuthClient[] = [];
afterEach(() => {
  for (const c of clients.splice(0)) c.destroy();
});

function client(storage: TokenStorage, reply: (url: string) => Response) {
  const events: AuthEvent[] = [];
  const sent: Array<{ url: string; authorization: string | null }> = [];
  const fetchImpl = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const view = fetchView(input, init);
    sent.push({
      url: view.url,
      authorization: new Headers(view.init.headers).get("Authorization"),
    });
    return reply(view.url);
  }) as typeof fetch;
  const c = new PyOidcAuthClient({
    authBaseUrl: BASE,
    redirectUri: "https://app.test/cb",
    crossTab: false,
    now: () => NOW,
    storage,
    fetchImpl,
    navigate: () => undefined,
    onEvent: (e) => events.push(e),
    security: { warnOnBrowserReadableRefresh: false },
  });
  clients.push(c);
  return { c, events, sent, fetchImpl };
}

function managed(reply: () => Response) {
  let mints = 0;
  const sm = new ServerManagedStorage({
    transport: "bearer-from-endpoint",
    tokenEndpoint: MINT,
    acknowledgeNoCsrf: true,
    fetchImpl: (async () =>
      mints++ === 0
        ? jsonRes(accessOnlyResponse(makeJwt({ sub: "u", exp: NOW + 90 }), NOW + 90))
        : reply()) as typeof fetch,
  });
  return sm;
}

describe("managed refresh keeps a valid token across transient failures", () => {
  it("still uses the cached token after the backend answers 503", async () => {
    const { c } = client(
      managed(() => new Response(null, { status: 503 })),
      () => jsonRes({}),
    );
    const first = await c.getToken({ refresh: "never" });
    expect(first).not.toBeNull();
    await expect(c.refresh({ force: true })).rejects.toMatchObject({ kind: "transient_server" });
    expect((await c.getToken({ refresh: "never" }))?.accessToken).toBe(first?.accessToken);
    expect((await c.getToken({ refresh: "never" }))?.accessToken).toBe(first?.accessToken);
  });

  it("drops the cached token when the backend refuses the session", async () => {
    const { c } = client(
      managed(() => new Response(null, { status: 401 })),
      () => jsonRes({}),
    );
    expect(await c.getToken({ refresh: "never" })).not.toBeNull();
    await expect(c.refresh({ force: true })).rejects.toMatchObject({
      kind: "terminal_invalid_session",
    });
    expect(await c.getToken({ refresh: "never" })).toBeNull();
  });
});

describe("an already expired refresh result is refused", () => {
  it("broker: no token-refreshed event and no request with the expired token", async () => {
    const s = new MemoryStorage();
    s.save(stored(makeJwt({ sub: "u", jti: "old", exp: NOW + 3600 }), NOW + 3600));
    const expiredJwt = makeJwt({ sub: "u", jti: "dead", exp: NOW - 1000 });
    const { c, events, sent } = client(s, (url) =>
      url === `${BASE}/token`
        ? jsonRes(tokenResponse(expiredJwt, NOW - 1000))
        : url === API
          ? new Response(null, {
              status: 401,
              headers: { "WWW-Authenticate": 'Bearer error="invalid_token"' },
            })
          : jsonRes({}),
    );
    const res = await c.fetch(API);
    expect(res.status).toBe(401);
    expect(events.some((e) => e.type === "token-refreshed")).toBe(false);
    expect(sent.filter((x) => x.url === API && x.authorization === `Bearer ${expiredJwt}`)).toEqual(
      [],
    );
  });

  it("managed: an expired provider token is not reported as a refresh", async () => {
    const full = stored(makeJwt({ sub: "u", exp: NOW - 1000 }), NOW - 1000);
    const dead = { ...full, refreshToken: undefined };
    const sm = new ServerManagedStorage({
      transport: "bearer-from-endpoint",
      tokenProvider: () => dead,
    });
    const { c, events } = client(sm, () => jsonRes({}));
    await expect(c.refresh({ force: true })).rejects.toThrow();
    expect(events.some((e) => e.type === "token-refreshed")).toBe(false);
  });
});
