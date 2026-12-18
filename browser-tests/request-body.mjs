/**
 * `auth.fetch` must deliver request bodies unchanged (first send, 401 retry,
 * Bearer and BFF) and refuse `no-cors`, which strips its headers.
 */
import http from "node:http";
import { eachBrowser, report, requireDist, serveDist } from "./harness.mjs";

requireDist();

const JSON_BODY = JSON.stringify({ query: "tas", n: 3, note: "größe ✓" });
const received = [];
let retryCount = 0;

function b64url(obj) {
  return Buffer.from(JSON.stringify(obj)).toString("base64url");
}
const JWT = (sub, n) =>
  `${b64url({ alg: "RS256", kid: "k1" })}.${b64url({ sub, n, exp: 4102444800 })}.c2ln`;

const server = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname.startsWith("/dist/")) {
    const body = serveDist(url.pathname);
    res.writeHead(body ? 200 : 404, { "Content-Type": "text/javascript" });
    return res.end(body ?? "");
  }
  if (url.pathname === "/") {
    res.writeHead(200, {
      "Content-Type": "text/html",
      "Set-Cookie": "session=PLACEHOLDER; Path=/; SameSite=Lax",
    });
    return res.end("<!doctype html><meta charset=utf-8><title>t</title>");
  }
  const chunks = [];
  req.on("data", (c) => chunks.push(c));
  req.on("end", () => {
    const body = Buffer.concat(chunks).toString("utf8");
    if (url.pathname === "/auth/v2/token") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(
        JSON.stringify({
          access_token: JWT("u", 2),
          refresh_token: JWT("u", 2),
          token_type: "Bearer",
          expires: Math.floor(Date.now() / 1000) + 3600,
        }),
      );
    }
    received.push({
      path: url.pathname,
      method: req.method,
      body,
      contentType: req.headers["content-type"] ?? null,
      authorization: req.headers["authorization"] ?? null,
      csrf: req.headers["x-csrftoken"] ?? null,
      cookie: req.headers["cookie"] ?? null,
    });
    if (url.pathname === "/retry" && retryCount++ === 0) {
      res.writeHead(401, { "WWW-Authenticate": 'Bearer error="invalid_token"' });
      return res.end();
    }
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end('{"ok":true}');
  });
});
await new Promise((r) => server.listen(0, "localhost", r));
const A = `http://localhost:${server.address().port}`;

const results = await eachBrowser(async (browser) => {
  received.length = 0;
  retryCount = 0;
  const page = await browser.newPage();
  await page.goto(`${A}/`);
  const out = await page.evaluate(
    async ({ A, JSON_BODY, token }) => {
      const mod = await import(`${A}/dist/index.js`);
      const json = { "Content-Type": "application/json" };
      const r = {};
      const attempt = async (key, fn) => {
        try {
          const res = await fn();
          r[key] = `status:${res.status}`;
        } catch (e) {
          r[key] = `threw:${e.constructor.name}`;
        }
      };

      await attempt("native", () =>
        fetch(`${A}/native`, { method: "POST", headers: json, body: JSON_BODY }),
      );

      const storage = new mod.MemoryStorage();
      storage.save({
        accessToken: token,
        refreshToken: token,
        tokenType: "Bearer",
        expiresAt: Math.floor(Date.now() / 1000) + 3600,
      });
      const bearer = new mod.PyOidcAuthClient({
        authBaseUrl: `${A}/auth/v2`,
        redirectUri: `${A}/cb`,
        storage,
        crossTab: false,
        security: { allowedResourceOrigins: [A], warnOnBrowserReadableRefresh: false },
      });
      await attempt("bearerString", () =>
        bearer.fetch(`${A}/bearer-string`, { method: "POST", headers: json, body: JSON_BODY }),
      );
      await attempt("bearerRequest", () =>
        bearer.fetch(
          new Request(`${A}/bearer-request`, { method: "POST", headers: json, body: JSON_BODY }),
        ),
      );
      const form = new FormData();
      form.append("field", "value-✓");
      await attempt("bearerForm", () =>
        bearer.fetch(`${A}/bearer-form`, { method: "POST", body: form }),
      );
      await attempt("bearerRetry", () =>
        bearer.fetch(`${A}/retry`, { method: "POST", headers: json, body: JSON_BODY }),
      );
      const frame = document.createElement("iframe");
      frame.src = `${A}/`;
      await new Promise((resolve) => {
        frame.onload = resolve;
        document.body.appendChild(frame);
      });
      const FrameRequest = frame.contentWindow.Request;
      const frameInit = {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Custom": "kept" },
        body: JSON_BODY,
        cache: "no-store",
      };
      const built = await bearer.buildRequest(new FrameRequest(`${A}/frame-built`, frameInit));
      r.frameBuilt = {
        method: built.method,
        custom: built.headers.get("X-Custom"),
        cache: built.cache,
        body: await built.text(),
      };
      await attempt("frameFetch", () =>
        bearer.fetch(new FrameRequest(`${A}/frame-fetch`, frameInit)),
      );
      await attempt("bearerNoCors", () =>
        bearer.fetch(`${A}/bearer-nocors`, { method: "POST", mode: "no-cors" }),
      );

      const bff = new mod.PyOidcAuthClient({
        authBaseUrl: `${A}/auth/v2`,
        redirectUri: `${A}/cb`,
        storage: new mod.ServerManagedStorage({
          transport: "bff",
          csrf: { headerName: "X-CSRFToken", token: () => "csrf-value" },
        }),
        crossTab: false,
        security: { allowedResourceOrigins: [A] },
      });
      await attempt("bffJson", () =>
        bff.fetch(`${A}/bff-json`, { method: "POST", headers: json, body: JSON_BODY }),
      );
      await attempt("bffNoCors", () =>
        bff.fetch(`${A}/bff-nocors`, { method: "POST", mode: "no-cors" }),
      );
      bearer.destroy();
      bff.destroy();
      return r;
    },
    { A, JSON_BODY, token: JWT("u", 1) },
  );
  await page.close();

  const at = (path) => received.filter((x) => x.path === path);
  const one = (path) => (at(path).length === 1 ? at(path)[0] : null);
  const failures = [];
  const expect = (ok, what) => {
    if (!ok) failures.push(what);
  };

  expect(one("/native")?.body === JSON_BODY, "native control");
  for (const path of ["/bearer-string", "/bearer-request"]) {
    const x = one(path);
    expect(x?.body === JSON_BODY, `${path} body`);
    expect(x?.contentType === "application/json", `${path} content-type`);
    expect(x?.authorization?.startsWith("Bearer "), `${path} authorization`);
  }
  const f = one("/bearer-form");
  expect(f?.contentType?.startsWith("multipart/form-data;"), "/bearer-form content-type");
  expect(f?.body.includes('name="field"') && f?.body.includes("value-✓"), "/bearer-form body");
  const retries = at("/retry");
  expect(out.bearerRetry === "status:200", "retry status");
  expect(retries.length === 2, "retry sent twice");
  expect(
    retries.every((x) => x.body === JSON_BODY),
    "retry bodies",
  );
  expect(retries[1]?.authorization !== retries[0]?.authorization, "retry used new token");
  const j = one("/bff-json");
  expect(j?.body === JSON_BODY, "/bff-json body");
  expect(j?.csrf === "csrf-value", "/bff-json csrf");
  expect(j?.cookie?.includes("session="), "/bff-json cookie");
  expect(
    out.frameBuilt.method === "POST" &&
      out.frameBuilt.custom === "kept" &&
      out.frameBuilt.cache === "no-store" &&
      out.frameBuilt.body === JSON_BODY,
    "iframe Request copied by buildRequest",
  );
  const fr = one("/frame-fetch");
  expect(fr?.method === "POST" && fr?.body === JSON_BODY, "iframe Request sent by fetch");
  expect(out.bearerNoCors === "threw:AuthError", "bearer no-cors refused");
  expect(out.bffNoCors === "threw:AuthError", "bff no-cors refused");
  expect(
    at("/bearer-nocors").length === 0 && at("/bff-nocors").length === 0,
    "no-cors sent nothing",
  );

  const bodyOf = (path) => {
    const x = at(path);
    return x.length ? x.map((y) => y.body.length).join("+") : "none";
  };
  return {
    pass: failures.length === 0,
    detail:
      `bytes native/string/request/retry/bff=${bodyOf("/native")}/${bodyOf("/bearer-string")}` +
      `/${bodyOf("/bearer-request")}/${bodyOf("/retry")}/${bodyOf("/bff-json")}` +
      ` frame=${out.frameBuilt.method}/${bodyOf("/frame-fetch")}` +
      ` noCors(bearer,bff)=${out.bearerNoCors},${out.bffNoCors}` +
      (failures.length ? ` FAILED: ${failures.join("; ")}` : ""),
  };
});

server.close();
process.exit(report("request bodies and request modes", results));
