import {
  createCipheriv,
  createHmac,
  hkdfSync,
  randomBytes,
  randomUUID,
} from "node:crypto";
import { createServer, type Server } from "node:http";

import { describe, expect } from "vitest";

import { DOOR_SECRET } from "../src/api.js";
import { permitSecret } from "../src/fixtures.js";
import type { GatewayHandle } from "../src/gateway.js";
import { throughMitm } from "../src/mitm.js";
import { scenario, type Cx } from "../src/scenario.js";

/**
 * Bitwarden Secrets Manager as a source, on the real binary: connected
 * through the gateway's door, read for an agent's request, and injected at
 * the destination. Bitwarden is a small server on loopback that speaks the
 * protocol with keys invented here for each scenario.
 *
 * What these scenes hold is what an agent can still use after something
 * changes at Bitwarden, so values are not kept between requests
 * (`SOURCE_VALUE_CACHE_SECS=0`) and the CONNECT cache is flushed as the
 * dashboard does. The windows themselves are the crate's Postgres tests'.
 */

const HEADER = "x-test-key";

// ── A small Bitwarden ───────────────────────────────────────────────────

/** `2.<iv>|<ciphertext>|<mac>` under a 64-byte key. */
const seal = (key: Buffer, plain: string): string => {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const text = Buffer.concat([cipher.update(plain, "utf8"), cipher.final()]);
  const mac = createHmac("sha256", key.subarray(32))
    .update(iv)
    .update(text)
    .digest();
  return `2.${[iv, text, mac].map((part) => part.toString("base64")).join("|")}`;
};

interface StoredSecret {
  value: string;
  projects: string[];
  /** Sealed with a key that is not the organization's. */
  forged?: boolean;
}

type Route = "signIn" | "projects" | "secrets" | "read";

interface FakeAnswer {
  status: number;
  headers?: Record<string, string>;
  body?: string;
}

interface FakeBitwarden {
  readonly url: string;
  readonly token: string;
  readonly clientSecret: string;
  readonly project: string;
  readonly otherProject: string;
  readonly secretId: string;
  /** What the token sees. */
  readonly projects: string[];
  readonly secrets: Map<string, StoredSecret>;
  /** What a route answers in place of its own answer. */
  readonly instead: Map<Route, FakeAnswer>;
  /** The bearer tokens it gave. */
  readonly bearers: string[];
  readonly count: (route: Route) => number;
  /** Paths asked for that Bitwarden does not have here. */
  readonly strays: string[];
  /** The token is revoked, and every session it opened. */
  revoke(): void;
  sealValue(value: string): string;
  close(): Promise<void>;
}

const startFakeBitwarden = (value: string): Promise<FakeBitwarden> =>
  new Promise((resolve, reject) => {
    const org = randomUUID();
    const client = randomUUID();
    const clientSecret = randomBytes(15).toString("hex");
    const seed = randomBytes(16);
    const orgKey = randomBytes(64);
    const tokenKey = Buffer.from(
      hkdfSync("sha256", seed, "bitwarden-accesstoken", "sm-access-token", 64),
    );
    const project = randomUUID();
    const secretId = randomUUID();
    const projects = [project];
    const secrets = new Map<string, StoredSecret>([
      [secretId, { value, projects: [project] }],
    ]);
    const instead = new Map<Route, FakeAnswer>();
    const bearers: string[] = [];
    const seen: Route[] = [];
    const strays: string[] = [];
    let revoked = false;

    const routeOf = (path: string): Route | null => {
      if (path === "/identity/connect/token") return "signIn";
      if (path === `/api/organizations/${org}/projects`) return "projects";
      if (path === `/api/organizations/${org}/secrets`) return "secrets";
      return path.startsWith("/api/secrets/") ? "read" : null;
    };

    const signIn = (body: string): FakeAnswer => {
      const form = new URLSearchParams(body);
      const known =
        form.get("grant_type") === "client_credentials" &&
        form.get("scope") === "api.secrets" &&
        form.get("client_id") === client &&
        form.get("client_secret") === clientSecret;
      if (!known || revoked) {
        return {
          status: 400,
          body: JSON.stringify({ error: "invalid_client" }),
        };
      }
      const claims = Buffer.from(
        JSON.stringify({ organization: org, nonce: randomUUID() }),
      ).toString("base64url");
      const bearer = `e30.${claims}.invented`;
      bearers.push(bearer);
      return {
        status: 200,
        body: JSON.stringify({
          access_token: bearer,
          expires_in: 3600,
          encrypted_payload: seal(
            tokenKey,
            JSON.stringify({ encryptionKey: orgKey.toString("base64") }),
          ),
        }),
      };
    };

    const listed = (id: string, stored: StoredSecret) => ({
      id,
      organizationId: org,
      key: seal(orgKey, "a name"),
      projects: stored.projects.map((each) => ({ id: each })),
      read: true,
      write: false,
    });

    const own = (route: Exclude<Route, "signIn">, path: string): FakeAnswer => {
      if (route === "projects") {
        const data = projects.map((id) => ({
          id,
          organizationId: org,
          name: seal(orgKey, "a project"),
          read: true,
          write: false,
        }));
        return {
          status: 200,
          body: JSON.stringify({ data, continuationToken: null }),
        };
      }
      if (route === "secrets") {
        const all = [...secrets].map(([id, stored]) => listed(id, stored));
        return { status: 200, body: JSON.stringify({ secrets: all }) };
      }
      const id = path.slice("/api/secrets/".length);
      const stored = secrets.get(id);
      return stored === undefined
        ? { status: 404 }
        : {
            status: 200,
            body: JSON.stringify({
              ...listed(id, stored),
              value: seal(
                stored.forged === true ? randomBytes(64) : orgKey,
                stored.value,
              ),
              note: seal(orgKey, ""),
            }),
          };
    };

    const server: Server = createServer((req, res) => {
      let raw = "";
      req.setEncoding("utf8");
      req.on("data", (chunk: string) => (raw += chunk));
      req.on("end", () => {
        const path = req.url ?? "";
        const route = routeOf(path);
        if (route === null) strays.push(path);
        else seen.push(route);
        const bearer = (req.headers.authorization ?? "").slice(
          "Bearer ".length,
        );
        const answer: FakeAnswer =
          route === null
            ? { status: 404 }
            : (instead.get(route) ??
              (route === "signIn"
                ? signIn(raw)
                : revoked || !bearers.includes(bearer)
                  ? { status: 401 }
                  : own(route, path)));
        res.writeHead(answer.status, {
          "content-type": "application/json",
          ...answer.headers,
        });
        res.end(answer.body ?? "");
      });
    });
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address();
      if (address === null || typeof address === "string") {
        reject(new Error("Bitwarden stub: no TCP address after listen"));
        return;
      }
      resolve({
        url: `http://127.0.0.1:${String(address.port)}`,
        token: `0.${client}.${clientSecret}:${seed.toString("base64")}`,
        clientSecret,
        project,
        otherProject: randomUUID(),
        secretId,
        projects,
        secrets,
        instead,
        bearers,
        count: (route) => seen.filter((each) => each === route).length,
        strays,
        revoke: () => {
          revoked = true;
        },
        sealValue: (plain) => seal(orgKey, plain),
        close: () =>
          new Promise<void>((done) => {
            server.closeAllConnections();
            server.close(() => done());
          }),
      });
    });
  });

// ── The scene ───────────────────────────────────────────────────────────

/** A call to the gateway's sources door, as the API makes it. */
const door = async (
  gw: GatewayHandle,
  cx: Cx,
  call: "connect" | "disconnect" | "status" | "entries" | "check",
  extra: Record<string, unknown> = {},
): Promise<{ status: number; text: string }> => {
  const res = await fetch(`${gw.origin}/internal/sources/${call}`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-gateway-secret": DOOR_SECRET,
    },
    body: JSON.stringify({
      organizationId: cx.ids.org,
      vaultId: cx.ids.vault,
      provider: "bitwarden",
      ...extra,
    }),
  });
  return { status: res.status, text: await res.text() };
};

const connect = (gw: GatewayHandle, cx: Cx, bw: FakeBitwarden) =>
  door(gw, cx, "connect", {
    params: {
      accessToken: bw.token,
      region: "self_hosted",
      projectId: bw.project,
    },
  });

/** Every row of every table, as text. */
const dump = async (cx: Cx): Promise<string> => {
  const tables = await cx.db.prisma.$queryRawUnsafe<{ name: string }[]>(
    `SELECT quote_ident(tablename) AS name FROM pg_tables WHERE schemaname = 'public'`,
  );
  const rows: string[] = [];
  for (const { name } of tables) {
    const found = await cx.db.prisma.$queryRawUnsafe<{ row: string }[]>(
      `SELECT t::text AS row FROM ${name} t`,
    );
    rows.push(...found.map((each) => each.row));
  }
  return rows.join("\n");
};

interface Scene {
  readonly bw: FakeBitwarden;
  readonly value: string;
  readonly gw: GatewayHandle;
  /** One agent request, past the CONNECT cache: the key the destination
   * got, if any. */
  ask(): Promise<string | undefined>;
}

/** A vault with one key that reads the fake's secret, and a gateway with
 * Secrets Manager on. Ends by searching the logs and the database. */
const withSecretsManager =
  (
    body: (cx: Cx, scene: Scene) => Promise<void>,
    env: Readonly<Record<string, string>> = {},
  ) =>
  async (cx: Cx): Promise<void> => {
    const value = `sk-invented-${randomBytes(12).toString("hex")}`;
    const bw = await startFakeBitwarden(value);
    try {
      const upstream = await cx.upstreamTls();
      await cx.seed({ withApiKey: true });
      const id = `${cx.ids.vault}-sec-bw`;
      await cx.db.prisma.secret.create({
        data: {
          id,
          name: id,
          type: "generic",
          scope: "workspace",
          workspaceId: cx.ids.vault,
          organizationId: cx.ids.org,
          valueSource: "bitwarden",
          sourceRef: `bw://${bw.secretId}`,
          encryptedValue: null,
          hostPattern: "127.0.0.1",
          injectionConfig: { headerName: HEADER },
        },
      });
      await permitSecret(cx.db.prisma, cx.ids, id);
      const gw = await cx.startGateway({
        env: {
          GATEWAY_INTERNAL_SECRET: DOOR_SECRET,
          BITWARDEN_SM: "1",
          BITWARDEN_SM_SERVER_URL: bw.url,
          SOURCE_VALUE_CACHE_SECS: "0",
          RUST_LOG: "debug",
          ...env,
        },
      });
      let asked = 0;
      const ask = async () => {
        const flushed = await fetch(`${gw.origin}/v1/cache/invalidate`, {
          method: "POST",
          headers: { authorization: `Bearer ${cx.ids.apiKey}` },
        });
        expect(flushed.status).toBe(200);
        const res = await throughMitm(gw.origin, {
          authority: upstream.authority,
          path: "/v1/models",
          token: cx.ids.sessionToken,
          caPath: gw.caPath,
        });
        expect(res.status).toBe(200);
        asked += 1;
        const seen = await upstream.waitForRequests(asked);
        return seen[asked - 1]?.header(HEADER);
      };

      await body(cx, { bw, value, gw, ask });

      // Whatever the scene did, nothing secret was written down.
      const logs = gw.logs();
      const rows = await dump(cx);
      // The search reads the right places.
      expect(logs).toContain(cx.ids.vault);
      expect(rows).toContain(cx.ids.vault);
      const values = [...bw.secrets.values()].map((each) => each.value);
      for (const secret of [
        bw.token,
        bw.clientSecret,
        bw.token.split(":")[1] ?? bw.token,
        value,
        ...values,
        ...bw.bearers,
      ]) {
        expect(logs).not.toContain(secret);
        expect(rows).not.toContain(secret);
      }
      expect(bw.strays).toEqual([]);
    } finally {
      await bw.close();
    }
  };

const NOT_CONNECTED = { connected: false, problem: "not_connected" };

describe("Bitwarden Secrets Manager, end to end", () => {
  scenario(
    "an agent's request carries the secret, and the next one after a disconnect does not",
    withSecretsManager(async (cx, { bw, value, gw, ask }) => {
      expect(await ask()).toBe(undefined);
      const connected = await connect(gw, cx, bw);
      expect(connected).toEqual({ status: 200, text: '{"name":null}' });
      expect(await ask()).toBe(value);

      const status = await door(gw, cx, "status");
      expect(JSON.parse(status.text)).toEqual({
        connected: true,
        problem: null,
      });
      const check = await door(gw, cx, "check", { ref: `bw://${bw.secretId}` });
      expect(JSON.parse(check.text)).toEqual({ result: "found" });
      // The Agent Access form names nothing, and browsing is not offered.
      const old = await door(gw, cx, "check", {
        ref: `bw://${bw.secretId}/password`,
      });
      expect(JSON.parse(old.text)).toEqual({ result: "not_found" });
      const entries = await door(gw, cx, "entries", { search: "example.com" });
      expect(entries.status).toBe(422);

      const gone = await door(gw, cx, "disconnect");
      expect(JSON.parse(gone.text)).toEqual({ disconnected: true });
      const asked = bw.count("read");
      expect(await ask()).toBe(undefined);
      expect(bw.count("read")).toBe(asked);
      // One sign-in, the connect's, served all of it.
      expect(bw.count("signIn")).toBe(1);
    }),
  );

  scenario(
    "a value rotated in Bitwarden is the one the next read sends",
    withSecretsManager(async (cx, { bw, gw, ask }) => {
      expect((await connect(gw, cx, bw)).status).toBe(200);
      await ask();
      bw.secrets.set(bw.secretId, {
        value: "sk-invented-rotated",
        projects: [bw.project],
      });
      expect(await ask()).toBe("sk-invented-rotated");
    }),
  );

  scenario(
    "a revoked token sends nothing, and reads as rejected",
    withSecretsManager(async (cx, { bw, value, gw, ask }) => {
      expect((await connect(gw, cx, bw)).status).toBe(200);
      expect(await ask()).toBe(value);
      bw.revoke();
      expect(await ask()).toBe(undefined);
      const status = await door(gw, cx, "status");
      expect(JSON.parse(status.text)).toEqual({
        connected: false,
        problem: "rejected",
      });
      // It rests: more requests do not ask Bitwarden again.
      const signedIn = bw.count("signIn");
      expect(await ask()).toBe(undefined);
      expect(bw.count("signIn")).toBe(signedIn);
      expect((await connect(gw, cx, bw)).status).toBe(422);
      expect(gw.logs()).toContain("sign_in_refused_check_token_and_region");
    }),
  );

  scenario(
    "a token that reaches more than its project is refused, and nothing is stored",
    withSecretsManager(async (cx, { bw, gw, ask }) => {
      const refused = async (reason: string) => {
        const answer = await connect(gw, cx, bw);
        expect(answer.status).toBe(422);
        expect(JSON.parse(answer.text)).toMatchObject({
          error: { code: "CONNECTION_REJECTED" },
        });
        expect(answer.text).not.toContain(reason);
        expect(gw.logs()).toContain(reason);
        const status = await door(gw, cx, "status");
        expect(JSON.parse(status.text)).toEqual(NOT_CONNECTED);
      };
      bw.projects.push(bw.otherProject);
      await refused("scope_extra_project");
      bw.projects.pop();
      // Shared with the machine account directly, in no project.
      bw.secrets.set(bw.otherProject, {
        value: "sk-invented-shared",
        projects: [],
      });
      await refused("scope_shared_secret");
      expect(await ask()).toBe(undefined);
      expect(bw.count("read")).toBe(0);
    }),
  );

  scenario(
    "a secret moved to another project stops, though the token still reads it",
    withSecretsManager(async (cx, { bw, value, gw, ask }) => {
      expect((await connect(gw, cx, bw)).status).toBe(200);
      expect(await ask()).toBe(value);
      bw.secrets.set(bw.secretId, { value, projects: [bw.otherProject] });
      expect(await ask()).toBe(undefined);
      expect(gw.logs()).toContain("scope_secret_moved");
    }),
  );

  scenario(
    "a token whose key half is not its own is refused, and nothing is stored",
    withSecretsManager(async (cx, { bw, gw }) => {
      const [left] = bw.token.split(":");
      const answer = await door(gw, cx, "connect", {
        params: {
          accessToken: `${left ?? ""}:${randomBytes(16).toString("base64")}`,
          region: "self_hosted",
          projectId: bw.project,
        },
      });
      expect(answer.status).toBe(422);
      expect(JSON.parse(answer.text)).toMatchObject({
        error: { code: "CONNECTION_REJECTED" },
      });
      expect(gw.logs()).toContain("bad_mac_check_token");
      const status = await door(gw, cx, "status");
      expect(JSON.parse(status.text)).toEqual(NOT_CONNECTED);
    }),
  );

  scenario(
    "a secret that does not open leaves the other keys reading",
    withSecretsManager(async (cx, { bw, value, gw, ask }) => {
      const forged = randomUUID();
      bw.secrets.set(forged, {
        value: "sk-invented-forged",
        projects: [bw.project],
        forged: true,
      });
      expect((await connect(gw, cx, bw)).status).toBe(200);
      const checked = await door(gw, cx, "check", { ref: `bw://${forged}` });
      expect(JSON.parse(checked.text)).toEqual({ result: "not_found" });
      expect(gw.logs()).toContain("bad_mac");
      // Nothing is kept here, so this is a new read.
      expect(await ask()).toBe(value);
    }),
  );

  // Most of these rest the source for a minute, so each has its scene.
  const failures: [
    name: string,
    answer: (bw: FakeBitwarden) => FakeAnswer,
    reason: string,
    check: string,
  ][] = [
    ["a limited rate", () => ({ status: 429 }), "rate_limited", "rate_limited"],
    [
      "a redirect",
      (bw) => ({
        status: 302,
        headers: { location: `${bw.url}/api/redirected` },
      }),
      "redirect_refused",
      "unavailable",
    ],
    [
      "an answer over the size limit",
      () => ({ status: 200, body: " ".repeat(65 * 1024) }),
      "answer_too_large",
      "unavailable",
    ],
    [
      "a value whose MAC is wrong",
      (bw) => {
        const sealed = bw.sealValue("sk-invented-forged");
        const cut = sealed.lastIndexOf("|") + 1;
        return {
          status: 200,
          body: JSON.stringify({
            id: bw.secretId,
            organizationId: JSON.parse(
              Buffer.from(
                bw.bearers[0]?.split(".")[1] ?? "",
                "base64url",
              ).toString(),
            ).organization,
            projects: [{ id: bw.project }],
            value: sealed.slice(0, cut) + randomBytes(32).toString("base64"),
          }),
        };
      },
      "bad_mac",
      "not_found",
    ],
  ];
  for (const [name, answer, reason, check] of failures) {
    scenario(
      `${name} on a read sends nothing`,
      withSecretsManager(async (cx, { bw, value, gw, ask }) => {
        expect((await connect(gw, cx, bw)).status).toBe(200);
        expect(await ask()).toBe(value);
        bw.instead.set("read", answer(bw));
        expect(await ask()).toBe(undefined);
        expect(gw.logs()).toContain(reason);
        const checked = await door(gw, cx, "check", {
          ref: `bw://${bw.secretId}`,
        });
        expect(JSON.parse(checked.text)).toEqual({ result: check });
        // Asked twice in all: the good read and the failed one.
        expect(bw.count("read")).toBe(2);
      }),
    );
  }

  scenario(
    "with the switch off, Secrets Manager is refused and its stored connection is none",
    withSecretsManager(async (cx, { bw, value, gw, ask }) => {
      expect((await connect(gw, cx, bw)).status).toBe(200);
      expect(await ask()).toBe(value);
      const stock = await cx.startGateway({
        env: { GATEWAY_INTERNAL_SECRET: DOOR_SECRET },
      });
      const status = await door(stock, cx, "status");
      expect(JSON.parse(status.text)).toEqual(NOT_CONNECTED);
      expect((await connect(stock, cx, bw)).status).toBe(400);
      const check = await door(stock, cx, "check", {
        ref: `bw://${bw.secretId}`,
      });
      expect(JSON.parse(check.text)).toEqual({ result: "invalid_ref" });
    }),
  );
});
