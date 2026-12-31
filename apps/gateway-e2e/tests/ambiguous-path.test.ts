import { expect } from "vitest";

import { decideApproval, waitForApproval } from "../src/control.js";
import type { WorldSpec } from "../src/fixtures.js";
import { parseStatusLine } from "../src/http.js";
import { rawExchange } from "../src/proxy-protocol.js";
import { scenario } from "../src/scenario.js";
import { PEPPER } from "../src/session.js";
import { websocketUpgrade } from "../src/websocket.js";

/**
 * The path the rules judge is the path the provider gets.
 *
 * Requests are written byte by byte: every HTTP client worth using resolves
 * `..` itself, so one would hide what is tested here. The stub provider
 * speaks HTTPS and records the exact request target it receives.
 */

const SECRET = "sk-e2e-ambiguous-path";

/** Only what is under `/allowed/` may be called, and the key is there. */
const ALLOWED_ONLY: WorldSpec = {
  secrets: [
    { hostPattern: "127.0.0.1", headerName: "x-test-key", value: SECRET },
  ],
  rules: [
    {
      name: "allowed",
      action: "allow",
      targets: [{ hostPattern: "127.0.0.1", pathPattern: "/allowed/*" }],
    },
    {
      name: "nothing else",
      action: "block",
      targets: [{ hostPattern: "127.0.0.1", pathPattern: "*" }],
    },
  ],
  permitAll: true,
};

interface Answer {
  readonly status: number;
  readonly body: string;
}

const parse = (reply: string): Answer => {
  const [head = "", ...body] = reply.split("\r\n\r\n");
  return {
    status: parseStatusLine(head.split("\r\n")[0] ?? ""),
    body: body.join("\r\n\r\n"),
  };
};

interface Door {
  readonly origin: string;
  readonly caPath: string;
  readonly token: string;
  readonly authority: string;
}

const port = (door: Door): number => Number(new URL(door.origin).port);

/** `/r/<host>/<path>` on the gateway itself. */
const addressForm = async (door: Door, target: string): Promise<Answer> =>
  parse(
    (
      await rawExchange(
        port(door),
        Buffer.from(
          `GET /r/${door.authority}${target} HTTP/1.1\r\nHost: gateway\r\nAuthorization: Bearer ${door.token}\r\nConnection: close\r\n\r\n`,
        ),
      )
    ).reply,
  );

/** `GET https://<host>/<path>` sent to the proxy. */
const absoluteForm = async (door: Door, target: string): Promise<Answer> =>
  parse(
    (
      await rawExchange(
        port(door),
        Buffer.from(
          `GET https://${door.authority}${target} HTTP/1.1\r\nHost: ${door.authority}\r\nProxy-Authorization: Basic ${Buffer.from(`x:${door.token}`).toString("base64")}\r\nConnection: close\r\n\r\n`,
        ),
      )
    ).reply,
  );

/** The request line as written, inside a CONNECT tunnel. */
const insideTunnel = (door: Door, path: string): Promise<Answer> =>
  websocketUpgrade(door.origin, { ...door, path, withUpgradeHeaders: false });

const DOORS = [
  ["the address form", addressForm],
  ["an absolute-form request", absoluteForm],
  ["a tunnel", insideTunnel],
] as const;

const REFUSED = [
  "/allowed/../secret",
  "/allowed/./../secret",
  "/allowed/%2e%2e/secret",
  "/allowed/.%2E/secret",
  "/allowed/%252e%252e/secret",
  "/allowed/..%2Fsecret",
  "/allowed/x%2F..%2F..%2Fsecret",
  "/allowed/..;/secret",
  "/allowed/..\\secret",
  "/allowed/..%5Csecret",
  "/allowed/%255C..%255Csecret",
  "/allowed/a%252Fb",
  "/allowed//secret",
  "/allowed/a%00",
  "/allowed/a%0D%0Ab",
];

/** What goes in, and what the provider gets. */
const SENT: ReadonlyArray<readonly [string, string]> = [
  ["/allowed/a%20b/100%25", "/allowed/a%20b/100%25"],
  ["/allowed/branches/feature%2Fx", "/allowed/branches/feature%2Fx"],
  ["/allowed/a?ref=..%2F..&q=%0A//", "/allowed/a?ref=..%2F..&q=%0A//"],
  [
    "/allowed/w.git/info/refs?service=git-upload-pack",
    "/allowed/w.git/info/refs?service=git-upload-pack",
  ],
  // An equivalent spelling is judged and sent as the plain one.
  ["/%61llowed/a%2Db", "/allowed/a-b"],
];

for (const [name, send] of DOORS) {
  scenario(`${name}: only the judged path reaches the provider`, async (cx) => {
    const upstream = await cx.upstreamTls();
    await cx.seed(ALLOWED_ONLY);
    const gw = await cx.startGateway({ env: PEPPER });
    const door = {
      origin: gw.origin,
      caPath: gw.caPath,
      token: cx.ids.sessionToken,
      authority: upstream.authority,
    };

    expect((await send(door, "/secret")).status).toBe(403);
    const got = [];
    for (const target of REFUSED) {
      const { status, body } = await send(door, target);
      const error = /"error":"([^"]*)"/.exec(body)?.[1];
      got.push([target, status, error, upstream.requests().map((r) => r.url)]);
    }
    expect(got).toEqual(
      REFUSED.map((target) => [target, 400, "ambiguous_path", []]),
    );

    for (const [target] of SENT) {
      expect((await send(door, target)).status, target).toBe(200);
    }
    const seen = await upstream.waitForRequests(SENT.length);
    expect(seen.map((r) => r.url)).toEqual(SENT.map(([, sent]) => sent));
    for (const request of seen) {
      expect(request.header("x-test-key")).toBe(SECRET);
    }
  });
}

scenario("an escaped letter does not slip past a block", async (cx) => {
  const upstream = await cx.upstreamTls();
  await cx.seed({
    rules: [
      {
        name: "no secrets",
        action: "block",
        targets: [
          { hostPattern: "127.0.0.1", pathPattern: "/repos/*/*/secrets/*" },
        ],
      },
    ],
  });
  const gw = await cx.startGateway({ env: PEPPER });
  const door = {
    origin: gw.origin,
    caPath: gw.caPath,
    token: cx.ids.sessionToken,
    authority: upstream.authority,
  };
  // Judged as the route it names.
  expect((await insideTunnel(door, "/repos/a/b/%73ecrets/x")).status).toBe(403);
  // A provider that decodes %2F would run a blocked route.
  for (const target of ["/repos/a/b/secrets%2Fx", "/repos/a%2Fb/secrets/x"]) {
    const answer = await insideTunnel(door, target);
    expect([target, answer.status]).toEqual([target, 400]);
    expect(answer.body).toContain("ambiguous_path");
  }
  expect(upstream.requests()).toHaveLength(0);
  // Where no rule reads it otherwise, it goes as sent.
  const branch = "/repos/a/b/branches/feature%2Fx";
  expect((await insideTunnel(door, branch)).status).toBe(200);
  expect((await upstream.waitForRequests(1))[0]?.url).toBe(branch);
});

scenario("a WebSocket upgrade follows the same rule", async (cx) => {
  const upstream = await cx.upstreamWs();
  await cx.seed(ALLOWED_ONLY);
  const gw = await cx.startGateway({ env: PEPPER });
  const upgrade = (path: string) =>
    websocketUpgrade(gw.origin, {
      authority: upstream.authority,
      path,
      token: cx.ids.sessionToken,
      caPath: gw.caPath,
    });

  for (const path of ["/allowed/../secret", "/allowed/%2e%2e/secret"]) {
    const res = await upgrade(path);
    expect([path, res.status]).toEqual([path, 400]);
    expect(res.json()).toMatchObject({ error: "ambiguous_path" });
  }
  expect(upstream.upgrades()).toHaveLength(0);
  expect((await upgrade("/allowed/so%63ket")).status).toBe(101);
  expect(upstream.upgrades()[0]?.url).toBe("/allowed/socket");
});

scenario("approvals, limits and logs name the path sent", async (cx) => {
  const upstream = await cx.upstreamTls();
  await cx.seed({
    withApiKey: true,
    rules: [
      {
        name: "ask",
        action: "allow",
        requireApproval: true,
        targets: [{ hostPattern: "127.0.0.1", pathPattern: "/ask/*" }],
      },
      {
        name: "twice",
        action: "allow",
        rateLimit: 2,
        rateLimitWindow: "hour",
        targets: [{ hostPattern: "127.0.0.1", pathPattern: "/limited" }],
      },
    ],
  });
  const gw = await cx.startGateway({ env: PEPPER });
  const door = {
    origin: gw.origin,
    caPath: gw.caPath,
    token: cx.ids.sessionToken,
    authority: upstream.authority,
  };

  const held = insideTunnel(door, "/%61sk/pay%2Dme");
  const card = await waitForApproval(gw, cx.ids.apiKey);
  expect(new URL(card.url).pathname).toBe("/ask/pay-me");
  await decideApproval(gw, cx.ids.apiKey, card.id, "approve");
  expect((await held).status).toBe(200);
  expect((await upstream.waitForRequests(1))[0]?.url).toBe("/ask/pay-me");
  expect(gw.logs()).toContain("/ask/pay-me");
  expect(gw.logs()).not.toContain("%61sk");

  // A refused path spends nothing, and two spellings share one count.
  expect((await insideTunnel(door, "/x/../limited")).status).toBe(400);
  const statuses = [];
  for (const target of ["/limited", "/%6Cimited", "/limite%64"]) {
    statuses.push((await insideTunnel(door, target)).status);
  }
  expect(statuses).toEqual([200, 200, 429]);
});
