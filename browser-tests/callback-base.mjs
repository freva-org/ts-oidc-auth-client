/**
 * A page with a cross-origin <base> must still get its callback URL cleaned:
 * code and state leave the address bar, the route stays.
 */
import http from "node:http";
import { eachBrowser, report, requireDist, serveDist } from "./harness.mjs";

requireDist();

const srv = http.createServer((req, res) => {
  const url = new URL(req.url, "http://localhost");
  if (url.pathname.startsWith("/dist/")) {
    const body = serveDist(url.pathname);
    res.writeHead(body ? 200 : 404, { "Content-Type": "text/javascript" });
    return res.end(body ?? "");
  }
  if (url.pathname === "/auth/v2/callback") {
    res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
    return res.end(
      JSON.stringify({
        access_token: "aaa.bbb.ccc",
        refresh_token: "aaa.bbb.ccc",
        token_type: "Bearer",
        expires: Math.floor(Date.now() / 1000) + 3600,
      }),
    );
  }
  res.writeHead(200, { "Content-Type": "text/html" });
  res.end(
    '<!doctype html><meta charset=utf-8><base href="https://cdn.example/assets/"><title>cb</title>',
  );
});
await new Promise((r) => srv.listen(0, "localhost", r));
const A = `http://localhost:${srv.address().port}`;

const results = await eachBrowser(async (browser) => {
  const page = await browser.newPage();
  await page.goto(`${A}/app/cb?code=REALCODE&state=s1#/plots/42`);
  const out = await page.evaluate(async (A) => {
    const mod = await import(`${A}/dist/index.js`);
    const auth = new mod.PyOidcAuthClient({
      authBaseUrl: `${A}/auth/v2`,
      redirectUri: `${A}/app/cb`,
      storage: new mod.MemoryStorage(),
      crossTab: false,
      security: {
        requireLoginTransaction: false,
        acknowledgeNoLoginTransaction: true,
        warnOnBrowserReadableRefresh: false,
      },
    });
    let error = null;
    try {
      await auth.handleCallback();
    } catch (e) {
      error = `${e.constructor.name}:${e.name}`;
    }
    auth.destroy();
    return { error, href: location.href };
  }, A);
  await page.close();
  const expected = `${A}/app/cb#/plots/42`;
  return {
    pass: out.error === null && out.href === expected,
    detail: `error=${out.error} href=${out.href.replace(A, "A")}`,
  };
});

srv.close();
process.exit(report("callback cleanup under a cross-origin <base>", results));
