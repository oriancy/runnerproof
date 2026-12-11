import assert from "node:assert/strict";
import { test } from "node:test";
import worker from "./index.mjs";

test("RunnerProof /go/* preserves customer_email, discount_code, utm_* and ?s= on Polar only with Referrer-Policy no-referrer", async () => {
  const res = await worker.fetch(
    new Request("https://runnerproof.oriancy.com/go/team?customer_email=SEC@ACME.IO&discount_code=founding&s=gh_pr&utm_campaign=gha"),
    { ASSETS: { fetch: async () => new Response("ok") } }
  );
  assert.equal(res.status, 302);
  assert.equal(res.headers.get("Referrer-Policy"), "no-referrer");
  const loc = new URL(res.headers.get("Location"));
  assert.equal(loc.hostname, "buy.polar.sh");
  assert.equal(loc.searchParams.get("customer_email"), "sec@acme.io");
  assert.equal(loc.searchParams.get("discount_code"), "FOUNDING");
  assert.equal(loc.searchParams.get("utm_source"), "gh_pr");
  assert.equal(loc.searchParams.get("utm_campaign"), "gha");

  const gh = await worker.fetch(
    new Request("https://runnerproof.oriancy.com/go/github?customer_email=sec@acme.io&s=test"),
    { ASSETS: { fetch: async () => new Response("ok") } }
  );
  assert.equal(gh.status, 302);
  assert.equal(gh.headers.get("Location"), "https://github.com/oriancy/runnerproof");
});
