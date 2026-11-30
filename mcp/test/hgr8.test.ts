import { InMemoryTransport, type JSONRPCMessage } from "@modelcontextprotocol/server";
import { createHmac } from "node:crypto";
import { afterEach, describe, expect, it } from "vitest";
import { HangarClient } from "../src/client.js";
import { redactText, sanitizeComment } from "../src/redaction.js";
import { createHangarServer } from "../src/tools.js";
import { PROJECT_HGR, ME_USER_ID, WRITER, callerFor, jsonResponse, testConfig } from "./fixtures.js";

// HGR-8: search/filters reach Plane (or are applied client-side where Plane
// ignores them), IDENTIFIER-N without project, comment alias + replay.

const ID1 = "11111111-1111-4111-8111-111111111111";
const ID2 = "22222222-2222-4222-8222-222222222222";
const ID3 = "33333333-3333-4333-8333-333333333333";
const item = (id: string, seq: number, name: string, extra: Record<string, unknown>) => ({
  id,
  project: PROJECT_HGR,
  sequence_id: seq,
  name,
  description_html: `<h3>Cause</h3><p>${name}</p>`,
  priority: "medium",
  state: "state-1",
  labels: [],
  assignees: [],
  created_at: "2026-11-01T00:00:00Z",
  updated_at: "2026-11-01T00:00:00Z",
  ...extra,
});
const ITEMS = [
  item(ID1, 5, "Hangar MCP", { priority: "high", labels: ["label-1"], assignees: ["user-1"] }),
  item(ID2, 6, "Dumont Code mods", { state: "state-2", priority: "low" }),
  item(ID3, 7, "Mobile-only per entity", {}),
];

interface Seen {
  method: string;
  url: URL;
  body?: Record<string, unknown>;
}

interface PlaneOptions {
  now?: () => number;
  items?: Array<Record<string, any>>;
  /** Answer a GET before the normal routes (e.g. a 429). */
  intercept?: (url: URL) => Response | undefined;
}

function plane(seen: Seen[], options: PlaneOptions = {}) {
  const items = options.items ?? ITEMS;
  const comments: Array<Record<string, unknown>> = [];
  let nextComment = 1;
  const fetcher = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    seen.push({ method, url, ...(body ? { body } : {}) });
    const path = url.pathname;
    const page = (results: unknown[]) => jsonResponse({ results, next_page_results: false, next_cursor: null });
    const intercepted = method === "GET" ? options.intercept?.(url) : undefined;
    if (intercepted) return intercepted;
    if (path === "/api/v1/users/me/") return jsonResponse({ id: ME_USER_ID, display_name: "Me" });
    if (method === "POST" && path.endsWith("/comments/")) {
      const dup = comments.find((c) => c.external_id && c.external_id === body?.external_id);
      if (dup) return jsonResponse({ error: "exists", id: dup.id }, 409);
      const record = {
        id: `c0ffee00-0000-4000-8000-${String(nextComment++).padStart(12, "0")}`,
        issue: /\/issues\/([^/]+)\/comments\/$/.exec(path)?.[1],
        project: PROJECT_HGR,
        created_by: ME_USER_ID,
        created_at: new Date((options.now ?? Date.now)()).toISOString(),
        ...body,
      };
      comments.unshift(record);
      return jsonResponse(record, 201);
    }
    if (method === "POST" && path.endsWith("/issues/")) {
      return jsonResponse({ ...ITEMS[0], ...body, id: ID3, sequence_id: 9 }, 201);
    }
    if (method === "PATCH") return jsonResponse({ ...ITEMS[0], ...body });
    if (method !== "GET") return jsonResponse({ error: "unexpected" }, 405);
    if (path.endsWith("/projects/")) return page([{ id: PROJECT_HGR, identifier: "HGR", name: "Hangar" }]);
    if (path.endsWith(`/projects/${PROJECT_HGR}/`))
      return jsonResponse({ id: PROJECT_HGR, identifier: "HGR", name: "Hangar" });
    if (path.endsWith("/work-items/search/")) {
      const q = (url.searchParams.get("search") ?? "").toLowerCase();
      // Like Plane: cuts at `limit` BEFORE anything the caller filters.
      const cut = Number(url.searchParams.get("limit") ?? "100");
      const issues = items
        .filter((i) => i.name.toLowerCase().includes(q))
        .slice(0, cut)
        .map((i) => ({
          name: i.name,
          id: i.id,
          sequence_id: i.sequence_id,
          project__identifier: "HGR",
          project_id: i.project,
        }));
      return jsonResponse({ issues });
    }
    const byIdentifier = /\/work-items\/HGR-(\d+)\/$/.exec(path);
    if (byIdentifier) {
      const found = items.find((i) => i.sequence_id === Number(byIdentifier[1]));
      return found ? jsonResponse(found) : jsonResponse({ error: "nf" }, 404);
    }
    if (path.endsWith("/comments/")) {
      // Like Plane's default: newest first by created_at; honours order_by.
      const order = url.searchParams.get("order_by") ?? "-created_at";
      const sign = order.startsWith("-") ? -1 : 1;
      const key = order.replace(/^-/, "");
      const sorted = comments.toSorted((a, b) => sign * String(a[key] ?? "").localeCompare(String(b[key] ?? "")));
      const issueId = /\/issues\/([^/]+)\/comments\/$/.exec(path)?.[1];
      return page(sorted.filter((c) => !c.issue || c.issue === issueId));
    }
    const comment = /\/comments\/([^/]+)\/$/.exec(path);
    if (comment) {
      const issueId = /\/issues\/([^/]+)\/comments\//.exec(path)?.[1];
      const found = comments.find((c) => c.id === comment[1] && (!c.issue || c.issue === issueId));
      return found ? jsonResponse(found) : jsonResponse({ error: "nf" }, 404);
    }
    const detail = /\/issues\/([0-9a-f-]{36})\/$/.exec(path);
    if (detail) {
      const found = items.find((i) => i.id === detail[1]);
      return found ? jsonResponse(found) : jsonResponse({ error: "nf" }, 404);
    }
    // Like Plane's v1 list: ignores search/state/labels/assignees/priority.
    if (path.endsWith("/issues/")) return page(ITEMS);
    if (path.endsWith("/states/")) {
      return page([
        { id: "state-1", name: "Todo" },
        { id: "state-2", name: "Done" },
      ]);
    }
    if (path.endsWith("/labels/")) return page([{ id: "label-1", name: "bug" }]);
    if (path.endsWith("/members/") && path.includes("/projects/"))
      return page([{ id: "user-1", display_name: "Cristian", role: 20 }]);
    if (path.endsWith("/workspaces/dumont/members/")) {
      return jsonResponse([{ id: "user-1", display_name: "Cristian", first_name: "Cristian", last_name: "" }]);
    }
    return jsonResponse({ error: "nf" }, 404);
  };
  return { fetcher, comments };
}

function client(seen: Seen[], now?: () => number, extra: PlaneOptions = {}) {
  const config = testConfig({ allowedProjects: ["HGR"] });
  const fake = plane(seen, { ...(now ? { now } : {}), ...extra });
  return {
    config,
    fake,
    hangar: new HangarClient(config, callerFor(WRITER), { fetch: fake.fetcher, ...(now ? { now } : {}) }),
  };
}

const identifiers = (records: Array<Record<string, unknown>>) => records.map((r) => r.sequence_id);

describe("HGR-8 search", () => {
  it("sends the text to Plane's search endpoint and returns only matches", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.searchWorkItems("mobile-only per entity", 10, undefined);
    expect(identifiers(page.results)).toEqual([7]);
    const call = seen.find((s) => s.url.pathname.endsWith("/work-items/search/"))!;
    expect(call.url.searchParams.get("search")).toBe("mobile-only per entity");
    expect(call.url.searchParams.get("workspace_search")).toBe("true");
    expect(seen.some((s) => s.url.pathname.endsWith("/issues/") && s.url.searchParams.has("search"))).toBe(false);
  });

  it("scopes to one project and returns an empty list when nothing matches", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.searchWorkItems("no such thing", 10, undefined, { project: "HGR" });
    expect(page).toEqual({ results: [], nextCursor: null });
    const call = seen.find((s) => s.url.pathname.endsWith("/work-items/search/"))!;
    expect(call.url.searchParams.get("project_id")).toBe(PROJECT_HGR);
    expect(call.url.searchParams.get("workspace_search")).toBe("false");
  });

  it("resolves an exact identifier straight to the item", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.searchWorkItems("hgr-6", 10, undefined);
    expect(identifiers(page.results)).toEqual([6]);
    expect(seen.some((s) => s.url.pathname.endsWith("/work-items/search/"))).toBe(false);
  });

  it("falls back to text search when the identifier does not exist", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.searchWorkItems("MO-4765", 10, undefined);
    expect(page.results).toEqual([]);
  });

  it("pages with a stable cursor and applies priority after reading the items", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const first = await hangar.searchWorkItems("m", 1, undefined);
    expect(first.results).toHaveLength(1);
    expect(first.nextCursor).not.toBeNull();
    const second = await hangar.searchWorkItems("m", 1, first.nextCursor!);
    expect(second.results[0]!.id).not.toBe(first.results[0]!.id);
    const high = await hangar.searchWorkItems("m", 10, undefined, { filters: { priority: "high" } });
    expect(identifiers(high.results)).toEqual([5]);
  });
});

describe("HGR-8 list filters", () => {
  const list = async (filters: Record<string, string>) => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.listWorkItems("HGR", 10, undefined, filters);
    return { page, seen };
  };

  it("filters by state, label, assignee, priority and search even though Plane ignores them", async () => {
    expect(identifiers((await list({ state: "Done" })).page.results)).toEqual([6]);
    expect(identifiers((await list({ state: "Todo" })).page.results)).toEqual([5, 7]);
    expect(identifiers((await list({ label: "bug" })).page.results)).toEqual([5]);
    expect(identifiers((await list({ assignee: "Cristian" })).page.results)).toEqual([5]);
    expect(identifiers((await list({ priority: "low" })).page.results)).toEqual([6]);
    expect(identifiers((await list({ search: "MOBILE" })).page.results)).toEqual([7]);
    expect(identifiers((await list({ state: "Todo", priority: "high" })).page.results)).toEqual([5]);
  });

  it("still sends the filters upstream, returns [] for no match and keeps the scan bounded", async () => {
    const { page, seen } = await list({ search: "nothing like this" });
    expect(page).toEqual({ results: [], nextCursor: null });
    const call = seen.find((s) => s.url.pathname.endsWith("/issues/"))!;
    expect(call.url.searchParams.get("search")).toBe("nothing like this");
    expect(call.url.searchParams.get("per_page")).toBe("100");
    expect(seen.filter((s) => s.url.pathname.endsWith("/issues/"))).toHaveLength(1);
  });

  it("without filters keeps the old page size", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    await hangar.listWorkItems("HGR", 7, undefined);
    expect(seen.find((s) => s.url.pathname.endsWith("/issues/"))!.url.searchParams.get("per_page")).toBe("7");
  });
});

describe("HGR-8 comment replay", () => {
  it("returns the existing comment for the identical text within 2 minutes", async () => {
    const seen: Seen[] = [];
    let now = Date.parse("2026-11-30T12:00:00Z");
    const { hangar, fake } = client(seen, () => now);
    const project = await hangar.resolveProject("HGR");
    const first = await hangar.addComment(project, ID1, "<p>hi</p><p>— via MCP</p>");
    expect(first.replayed).toBe(false);
    now += 90_000; // crosses a bucket boundary: the look-back still finds it
    const again = await hangar.addComment(project, ID1, "<p>hi</p><p>— via MCP</p>");
    expect(again.replayed).toBe(true);
    expect(again.record.id).toBe(first.record.id);
    expect(fake.comments).toHaveLength(1);
    now += 60_000; // 2.5 minutes after the first
    const later = await hangar.addComment(project, ID1, "<p>hi</p><p>— via MCP</p>");
    expect(later.replayed).toBe(false);
    expect(fake.comments).toHaveLength(2);
  });

  it("uses Plane's external id conflict when the look-back cannot see the first one", async () => {
    const seen: Seen[] = [];
    const now = Date.parse("2026-11-30T12:00:00Z");
    const { hangar, fake } = client(seen, () => now);
    const project = await hangar.resolveProject("HGR");
    const first = await hangar.addComment(project, ID1, "<p>x</p>");
    // Hide it from the list (replica lag): only the POST conflict can catch the repeat.
    const hidden = fake.comments.splice(0);
    fake.comments.length = 0;
    const originalFetch = fake.fetcher;
    const lagging = new HangarClient(testConfig({ allowedProjects: ["HGR"] }), callerFor(WRITER), {
      now: () => now,
      fetch: async (input, init) => {
        const url = new URL(String(input));
        if (init?.method === undefined && url.pathname.endsWith("/comments/")) {
          return jsonResponse({ results: [], next_page_results: false, next_cursor: null });
        }
        if (init?.method === "POST") fake.comments.push(...hidden);
        return originalFetch(input, init);
      },
    });
    const again = await lagging.addComment(await lagging.resolveProject("HGR"), ID1, "<p>x</p>");
    expect(again.replayed).toBe(true);
    expect(again.record.id).toBe(first.record.id);
  });

  it("does not treat another author's identical comment as a repeat", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen);
    fake.comments.push({
      id: "c0ffee00-0000-4000-8000-0000000000aa",
      created_by: "someone-else",
      created_at: new Date().toISOString(),
      comment_html: "<p>x</p>",
    });
    const project = await hangar.resolveProject("HGR");
    const result = await hangar.addComment(project, ID1, "<p>x</p>");
    expect(result.replayed).toBe(false);
  });
});

// ------------------------------------------------------------ round 2
const bulk = (count: number, project: string, name = "bulk") =>
  Array.from({ length: count }, (_, index) =>
    item(`aaaaaaaa-aaaa-4aaa-8aaa-${String(index + 1).padStart(12, "0")}`, 1000 - index, `${name} ${index}`, {
      project,
    })
  );
const typeOf = (value: unknown) => (value === null ? "null" : Array.isArray(value) ? "array" : typeof value);
const detailCalls = (seen: Seen[]) =>
  seen.filter((s) => s.method === "GET" && /\/issues\/[0-9a-f-]{36}\/$/.test(s.url.pathname));

describe("HGR-8 search budget and truncation", () => {
  it("asks Plane for 500 hits and flags truncated when outside-allowlist hits fill the limit", async () => {
    const seen: Seen[] = [];
    const outside = bulk(500, "99999999-9999-4999-8999-999999999999", "zz");
    const inside = [item(ID1, 5, "zz mine", {})];
    const { hangar } = client(seen, undefined, { items: [...outside, ...inside] });
    const page = await hangar.searchWorkItems("zz", 10, undefined);
    const call = seen.find((s) => s.url.pathname.endsWith("/work-items/search/"))!;
    expect(call.url.searchParams.get("limit")).toBe("500");
    expect(page.results).toEqual([]);
    expect(page.truncated).toBe(true);
    const scoped = await hangar.searchWorkItems("zz", 10, undefined, { project: "HGR" });
    expect(scoped.truncated).toBe(true);
    const searches = seen.filter((s) => s.url.pathname.endsWith("/work-items/search/"));
    expect(searches.at(-1)!.url.searchParams.get("project_id")).toBe(PROJECT_HGR);
  });

  it("does not flag truncated when Plane returned fewer hits than asked", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    const page = await hangar.searchWorkItems("m", 10, undefined);
    expect(page.truncated).toBeUndefined();
  });

  it("hydrates at most 20 hits per call and pages the rest", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen, undefined, { items: bulk(30, PROJECT_HGR) });
    const first = await hangar.searchWorkItems("bulk", 50, undefined);
    expect(first.results).toHaveLength(20);
    expect(first.nextCursor).not.toBeNull();
    expect(detailCalls(seen)).toHaveLength(20);
    expect(seen.filter((s) => !s.url.pathname.endsWith("/projects/")).length).toBeLessThanOrEqual(21);
    const second = await hangar.searchWorkItems("bulk", 50, first.nextCursor!);
    expect(second.results).toHaveLength(10);
    expect(second.nextCursor).toBeNull();
    const ids = [...first.results, ...second.results].map((r) => r.id);
    expect(new Set(ids).size).toBe(30);
  });

  it("returns what it has, with a cursor at the failing hit, when Plane rate-limits mid-hydration", async () => {
    const seen: Seen[] = [];
    const items = bulk(10, PROJECT_HGR);
    let limited = true;
    const { hangar } = client(seen, undefined, {
      items,
      intercept: (url) =>
        limited && url.pathname.includes(items[2]!.id) ? jsonResponse({ error: "slow down" }, 429) : undefined,
    });
    const first = await hangar.searchWorkItems("bulk", 10, undefined);
    expect(first.results.map((r) => r.id)).toEqual([items[0]!.id, items[1]!.id]);
    expect(first.nextCursor).not.toBeNull();
    limited = false;
    const second = await hangar.searchWorkItems("bulk", 10, first.nextCursor!);
    expect(second.results[0]!.id).toBe(items[2]!.id);
    expect(second.results).toHaveLength(8);
  });

  it("propagates the rate limit when the very first hit fails", async () => {
    const seen: Seen[] = [];
    const items = bulk(3, PROJECT_HGR);
    const { hangar } = client(seen, undefined, {
      items,
      intercept: (url) => (url.pathname.includes(items[0]!.id) ? jsonResponse({}, 429) : undefined),
    });
    await expect(hangar.searchWorkItems("bulk", 10, undefined)).rejects.toMatchObject({
      code: "UPSTREAM_RATE_LIMITED",
    });
  });

  it("keeps hydrating for a rare priority instead of returning an empty page with a cursor", async () => {
    const seen: Seen[] = [];
    const items = bulk(30, PROJECT_HGR);
    for (const [index, i] of items.entries()) i.priority = index === 12 ? "urgent" : "low";
    const { hangar } = client(seen, undefined, { items });
    const page = await hangar.searchWorkItems("bulk", 10, undefined, { filters: { priority: "urgent" } });
    expect(page.results.map((r) => r.id)).toEqual([items[12]!.id]);
    expect(detailCalls(seen).length).toBeLessThanOrEqual(20);
    // Nothing urgent in the first 20 hits: an empty page is only allowed once the budget is spent.
    const none = await hangar.searchWorkItems("bulk", 10, undefined, { filters: { priority: "none" } });
    expect(none.results).toEqual([]);
    expect(detailCalls(seen).length - 20).toBe(20);
    expect(none.nextCursor).not.toBeNull();
  });

  it("refuses a cursor from the previous server version", async () => {
    const seen: Seen[] = [];
    const { hangar, config } = client(seen, undefined, { items: bulk(30, PROJECT_HGR) });
    const fresh = await hangar.searchWorkItems("bulk", 10, undefined);
    expect(fresh.nextCursor).not.toBeNull();
    // Rebuild the same cursor as version 1, signed with the same key.
    const [payload] = fresh.nextCursor!.slice("hmc1.".length).split(".");
    const state = JSON.parse(Buffer.from(payload!, "base64url").toString("utf8"));
    const secret = createHmac("sha256", config.cursorSecret).update("hangar-mcp-cursor\u0000user-writer").digest("hex");
    const old = (() => {
      const body = Buffer.from(JSON.stringify({ ...state, version: 1 })).toString("base64url");
      return `hmc1.${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
    })();
    await expect(hangar.searchWorkItems("bulk", 10, old)).rejects.toMatchObject({
      code: "INVALID_CURSOR",
      message: "cursor from an older server version; start the search again",
    });
    await expect(hangar.searchWorkItems("bulk", 10, "hmc1.junk.junk")).rejects.toMatchObject({
      code: "INVALID_CURSOR",
      message: "The pagination cursor is invalid",
    });
  });
});

describe("HGR-8 filtered list that matches nothing", () => {
  it("says scanned_without_match on empty pages that still have a cursor", async () => {
    const seen: Seen[] = [];
    const config = testConfig({ allowedProjects: ["HGR"], maxSearchPages: 1 });
    const pages = [0, 1, 2].map((n) => bulk(3, PROJECT_HGR, `p${n}`));
    const fake = plane(seen);
    const hangar = new HangarClient(config, callerFor(WRITER), {
      fetch: async (input, init) => {
        const url = new URL(String(input));
        if ((init?.method ?? "GET") === "GET" && url.pathname.endsWith(`/projects/${PROJECT_HGR}/issues/`)) {
          const at = Number(url.searchParams.get("cursor") ?? "0");
          return jsonResponse({
            results: pages[at],
            next_page_results: at < 2,
            next_cursor: at < 2 ? String(at + 1) : null,
          });
        }
        return fake.fetcher(input, init);
      },
    });
    let cursor: string | undefined;
    for (let round = 0; round < 3; round += 1) {
      // oxlint-disable-next-line no-await-in-loop
      const page = await hangar.listWorkItems("HGR", 10, cursor, { state: "Done" });
      expect(page.results).toEqual([]);
      if (round < 2) {
        expect(page.scannedWithoutMatch).toBe(true);
        expect(page.nextCursor).not.toBeNull();
        cursor = page.nextCursor!;
      } else {
        expect(page.scannedWithoutMatch).toBeUndefined();
        expect(page.nextCursor).toBeNull();
      }
    }
  });

  it("does not add the flag without a filter or with matches", async () => {
    const seen: Seen[] = [];
    const { hangar } = client(seen);
    expect((await hangar.listWorkItems("HGR", 10, undefined)).scannedWithoutMatch).toBeUndefined();
    expect((await hangar.listWorkItems("HGR", 10, undefined, { state: "Done" })).scannedWithoutMatch).toBeUndefined();
  });

  it("refuses a version 1 cursor of a filtered list but not of an unfiltered one", async () => {
    const seen: Seen[] = [];
    const { hangar, config } = client(seen);
    const secret = createHmac("sha256", config.cursorSecret).update("hangar-mcp-cursor\u0000user-writer").digest("hex");
    const forge = (scope: string) => {
      const body = Buffer.from(
        JSON.stringify({ version: 1, resource: "work_items", scope, projectIndex: 0, upstreamCursor: null, offset: 0 })
      ).toString("base64url");
      return `hmc1.${body}.${createHmac("sha256", secret).update(body).digest("base64url")}`;
    };
    // Scope strings as built by the client: resource|project|params.
    const filtered = `work_items|${PROJECT_HGR}|${JSON.stringify([["state", "state-2"]].toSorted())}`;
    await expect(hangar.listWorkItems("HGR", 10, forge(filtered), { state: "Done" })).rejects.toMatchObject({
      code: "INVALID_CURSOR",
      message: expect.stringContaining("older server version"),
    });
  });
});

describe("HGR-8 comment replay, round 2", () => {
  const T0 = Date.parse("2026-11-30T12:00:00Z");

  it("does not treat the same text with different markup as a repeat", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen, () => T0);
    const project = await hangar.resolveProject("HGR");
    await hangar.addComment(project, ID1, "<p>+1</p><p>— via MCP</p>");
    const other = await hangar.addComment(project, ID1, "<p><strong>+1</strong></p><p>— via MCP</p>");
    expect(other.replayed).toBe(false);
    expect(fake.comments).toHaveLength(2);
  });

  it("posts again once the 2 minute window has passed", async () => {
    const seen: Seen[] = [];
    let now = T0;
    const { hangar, fake } = client(seen, () => now);
    const project = await hangar.resolveProject("HGR");
    await hangar.addComment(project, ID1, "<p>+1</p>");
    now += 119_000;
    expect((await hangar.addComment(project, ID1, "<p>+1</p>")).replayed).toBe(true);
    now += 2_000;
    expect((await hangar.addComment(project, ID1, "<p>+1</p>")).replayed).toBe(false);
    expect(fake.comments).toHaveLength(2);
  });

  it("propagates a rate limit on the look-back instead of posting without dedupe", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen, () => T0, {
      intercept: (url) => (url.pathname.endsWith("/comments/") ? jsonResponse({}, 429) : undefined),
    });
    const project = await hangar.resolveProject("HGR");
    await expect(hangar.addComment(project, ID1, "<p>x</p>")).rejects.toMatchObject({ code: "UPSTREAM_RATE_LIMITED" });
    expect(seen.some((s) => s.method === "POST")).toBe(false);
    expect(fake.comments).toHaveLength(0);
  });

  it("still posts when the look-back fails for another tolerated reason", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen, () => T0, {
      intercept: (url) => (url.pathname.endsWith("/comments/") ? jsonResponse({}, 503) : undefined),
    });
    const project = await hangar.resolveProject("HGR");
    expect((await hangar.addComment(project, ID1, "<p>x</p>")).replayed).toBe(false);
    expect(fake.comments).toHaveLength(1);
  });

  it("returns a reused comment redacted", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen, () => T0);
    const html = "<p>db postgres://app:hunter2pw@db.internal/prod and bob@example.com</p>";
    fake.comments.push({
      id: "c0ffee00-0000-4000-8000-0000000000bb",
      issue: ID1,
      created_by: ME_USER_ID,
      created_at: new Date(T0 - 30_000).toISOString(),
      comment_html: html,
    });
    const project = await hangar.resolveProject("HGR");
    const reused = await hangar.addComment(project, ID1, html);
    expect(reused.replayed).toBe(true);
    const safe = JSON.stringify(sanitizeComment(reused.record));
    expect(safe).not.toContain("hunter2pw");
    expect(safe).not.toContain("bob@example.com");
  });

  it("answers a clean 404 when the 409 points at a comment of another item", async () => {
    const seen: Seen[] = [];
    const { hangar, fake } = client(seen, () => T0);
    const project = await hangar.resolveProject("HGR");
    const first = await hangar.addComment(project, ID1, "<p>secret plan</p>");
    const lying = new HangarClient(testConfig({ allowedProjects: ["HGR"] }), callerFor(WRITER), {
      now: () => T0,
      fetch: async (input, init) => {
        const url = new URL(String(input));
        if (init?.method === "POST" && url.pathname.includes(ID2)) {
          return jsonResponse({ error: "exists", id: first.record.id }, 409);
        }
        return fake.fetcher(input, init);
      },
    });
    const error = await lying.addComment(await lying.resolveProject("HGR"), ID2, "<p>secret plan</p>").catch((e) => e);
    expect(error).toMatchObject({ code: "UPSTREAM_NOT_FOUND" });
    expect(String((error as Error).message)).not.toContain("secret plan");
  });
});

// ------------------------------------------------------------ tool level
const open: Array<() => Promise<void>> = [];
afterEach(async () => {
  await Promise.all(open.splice(0).map((close) => close()));
});

async function tools(seen: Seen[], audits: Array<Record<string, unknown>> = []) {
  const config = testConfig({ allowedProjects: ["HGR"] });
  const fake = plane(seen);
  const server = createHangarServer(config, new HangarClient(config, callerFor(WRITER), { fetch: fake.fetcher }), {
    principal: WRITER,
    audit: (record) => audits.push({ ...record }),
  });
  const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
  await server.connect(serverTransport);
  await clientTransport.start();
  let id = 0;
  const rpc = (method: string, params: Record<string, unknown>) =>
    new Promise<Record<string, any>>((resolve, reject) => {
      id += 1;
      const mine = id;
      const previous = clientTransport.onmessage;
      // oxlint-disable-next-line prefer-add-event-listener
      clientTransport.onmessage = (response: JSONRPCMessage) => {
        if (!("id" in response) || response.id !== mine) return;
        // oxlint-disable-next-line prefer-add-event-listener
        clientTransport.onmessage = previous;
        resolve(response as Record<string, any>);
      };
      void clientTransport.send({ jsonrpc: "2.0", id: mine, method, params }).catch(reject);
    });
  await rpc("initialize", {
    protocolVersion: "2025-11-25",
    capabilities: {},
    clientInfo: { name: "hgr8", version: "1" },
  });
  await clientTransport.send({ jsonrpc: "2.0", method: "notifications/initialized" });
  open.push(async () => {
    await clientTransport.close();
    await server.close();
  });
  return {
    fake,
    call: async (name: string, args: Record<string, unknown>) => {
      const response = await rpc("tools/call", { name, arguments: args });
      return response.result as Record<string, any>;
    },
    list: async () => (await rpc("tools/list", {})).result.tools as Array<Record<string, any>>,
  };
}

describe("HGR-8 tools", () => {
  it("lists comments of HGR-5 without project", async () => {
    const seen: Seen[] = [];
    const t = await tools(seen);
    const result = await t.call("hangar_list_work_item_comments", { work_item: "HGR-5", response_format: "json" });
    expect(result.isError).toBeUndefined();
    expect(result.structuredContent.results).toEqual([]);
    // Still accepted with project, as before.
    const withProject = await t.call("hangar_list_work_item_comments", { project: "HGR", work_item: "HGR-5" });
    expect(withProject.isError).toBeUndefined();
    // A bare UUID still needs the project.
    const bad = await t.call("hangar_list_work_item_comments", { work_item: ID1 });
    expect(bad.isError).toBe(true);
    expect(bad.structuredContent.error.code).toBe("INVALID_ARGUMENT");
  });

  it("accepts comment as an alias of body, keeps body, and replays a repeat", async () => {
    const seen: Seen[] = [];
    const t = await tools(seen);
    const a = await t.call("hangar_add_comment", { work_item: "HGR-5", comment: "via alias" });
    expect(a.isError).toBeUndefined();
    expect(a.structuredContent.idempotent_replay).toBe(false);
    const b = await t.call("hangar_add_comment", { work_item: "HGR-5", body: "via alias" });
    expect(b.structuredContent.idempotent_replay).toBe(true);
    expect(b.structuredContent.id).toBe(a.structuredContent.id);
    const c = await t.call("hangar_add_comment", { work_item: "HGR-5", body: "other text" });
    expect(c.structuredContent.idempotent_replay).toBe(false);
    const none = await t.call("hangar_add_comment", { work_item: "HGR-5" });
    expect(none.isError).toBe(true);
    expect(t.fake.comments).toHaveLength(2);
  });

  it("body wins over comment, either one is needed, and the schema advertises both", async () => {
    const seen: Seen[] = [];
    const audits: Array<Record<string, unknown>> = [];
    const t = await tools(seen, audits);
    const both = await t.call("hangar_add_comment", {
      work_item: "HGR-5",
      body: "from body",
      comment: "from comment",
      response_format: "json",
    });
    expect(both.isError).toBeUndefined();
    expect(both.structuredContent.comment).toContain("from body");
    expect(JSON.stringify(t.fake.comments)).not.toContain("from comment");
    const none = await t.call("hangar_add_comment", { work_item: "HGR-5", response_format: "json" });
    expect(none.isError).toBe(true);
    expect(none.structuredContent.error.code).toBe("INVALID_ARGUMENT");
    expect(none.structuredContent.error.message).toContain("body");
    const schema = (await t.list()).find((tool) => tool.name === "hangar_add_comment")!.inputSchema;
    expect(Object.keys(schema.properties)).toEqual(expect.arrayContaining(["body", "comment"]));
    expect(JSON.stringify(schema.properties.body)).toMatch(/required/);
    expect(JSON.stringify(schema.properties.comment)).toMatch(/required/);
    // The audit line of a replay keeps fields_changed and adds replayed.
    await t.call("hangar_add_comment", { work_item: "HGR-5", body: "from body" });
    const adds = audits.filter((a) => a.tool === "hangar_add_comment" && a.outcome === "success");
    expect(adds[0]!.fields_changed).toEqual(["comment"]);
    expect(adds[0]!.replayed).toBeUndefined();
    expect(adds.at(-1)!.fields_changed).toEqual(["comment"]);
    expect(adds.at(-1)!.replayed).toBe(true);
  });

  it("search is bounded to 20 reads and says truncated through the tool", async () => {
    const seen: Seen[] = [];
    const t = await tools(seen);
    const found = await t.call("hangar_search_work_items", { query: "m", limit: 50, response_format: "json" });
    expect(found.structuredContent.truncated).toBeUndefined();
    const schema = (await t.list()).find((tool) => tool.name === "hangar_search_work_items")!;
    expect(schema.description).toMatch(/at most 20/);
    expect(schema.description).toMatch(/order_by only sorts the items inside the returned page/);
    const list = (await t.list()).find((tool) => tool.name === "hangar_list_work_items")!;
    expect(list.description).toMatch(/scanned_without_match/);
  });

  it("search and list reach the filters through the tools, and the description keeps its lines", async () => {
    const seen: Seen[] = [];
    const t = await tools(seen);
    const found = await t.call("hangar_search_work_items", { query: "dumont code", response_format: "json" });
    expect(found.structuredContent.results.map((r: any) => r.identifier)).toEqual(["HGR-6"]);
    expect(found.structuredContent.results[0].description).toBe("Cause\nDumont Code mods");
    const empty = await t.call("hangar_search_work_items", { query: "zzz", response_format: "json" });
    expect(empty.structuredContent.results).toEqual([]);
    const listed = await t.call("hangar_list_work_items", { project: "HGR", state: "Done", response_format: "json" });
    expect(listed.structuredContent.results.map((r: any) => r.identifier)).toEqual(["HGR-6"]);
  });

  it("keeps accepting every argument set the tools took before", async () => {
    const seen: Seen[] = [];
    const t = await tools(seen);
    const calls: Array<[string, Record<string, unknown>]> = [
      ["hangar_list_projects", { limit: 10, response_format: "json" }],
      ["hangar_get_project", { project: "HGR" }],
      [
        "hangar_list_work_items",
        {
          project: "HGR",
          state: "Todo",
          assignee: "Cristian",
          label: "bug",
          priority: "high",
          order_by: "-updated_at",
          search: "mcp",
          limit: 5,
          response_format: "json",
        },
      ],
      ["hangar_get_work_item", { work_item: "HGR-5" }],
      ["hangar_get_work_item", { work_item: ID1, project: "HGR" }],
      [
        "hangar_search_work_items",
        { query: "mcp", project: "HGR", priority: "high", order_by: "created_at", limit: 5 },
      ],
      ["hangar_search_work_items", { query: "mcp" }],
      ["hangar_list_work_item_comments", { project: "HGR", work_item: "HGR-5" }],
      ["hangar_list_work_item_comments", { project: "HGR", work_item: "5" }],
      ["hangar_list_states", { project: "HGR" }],
      ["hangar_list_labels", { project: "HGR" }],
      ["hangar_list_members", {}],
      ["hangar_list_members", { project: "HGR" }],
      [
        "hangar_create_work_item",
        {
          project: "HGR",
          name: "New",
          description: "d",
          labels: ["bug"],
          assignees: ["me"],
          state: "Todo",
          priority: "low",
          idempotency_key: "k1",
        },
      ],
      ["hangar_update_work_item", { work_item: "HGR-5", name: "Renamed", append_description: "more", state: "Done" }],
      ["hangar_update_work_item", { work_item: ID1, project: "HGR", priority: "urgent" }],
      ["hangar_add_comment", { work_item: "HGR-5", body: "a body" }],
      ["hangar_add_comment", { work_item: ID1, project: "HGR", body: "another", response_format: "json" }],
    ];
    const shapes: Record<string, string[]> = {
      hangar_list_projects: ["results", "next_cursor"],
      hangar_get_project: ["id", "identifier", "name"],
      hangar_list_work_items: ["results", "next_cursor"],
      hangar_get_work_item: ["id", "identifier", "project", "name", "priority", "state"],
      hangar_search_work_items: ["results", "next_cursor"],
      hangar_list_work_item_comments: ["results", "next_cursor"],
      hangar_list_states: ["results", "next_cursor"],
      hangar_list_labels: ["results", "next_cursor"],
      hangar_list_members: ["results", "next_cursor"],
      hangar_create_work_item: ["id", "identifier", "name", "idempotent_replay"],
      hangar_update_work_item: ["id", "identifier", "name"],
      hangar_add_comment: ["id", "comment", "actor", "created_at", "work_item", "idempotent_replay"],
    };
    const types: Record<string, Record<string, string>> = {
      hangar_list_work_items: { results: "array", next_cursor: "null" },
      hangar_search_work_items: { results: "array", next_cursor: "null" },
      hangar_get_work_item: { id: "string", identifier: "string", name: "string" },
      hangar_create_work_item: { idempotent_replay: "boolean", identifier: "string" },
      hangar_add_comment: { id: "string", comment: "string", work_item: "string", idempotent_replay: "boolean" },
    };
    for (const [name, args] of calls) {
      // Sequential on purpose: the fake keeps state between calls.
      // oxlint-disable-next-line no-await-in-loop
      const result = await t.call(name, { response_format: "json", ...args });
      const label = `${name} ${JSON.stringify(args)}`;
      expect(result.isError, label).toBeUndefined();
      expect(Object.keys(result.structuredContent), label).toEqual(expect.arrayContaining(shapes[name]!));
      for (const [key, type] of Object.entries(types[name] ?? {})) {
        expect(typeOf(result.structuredContent[key]), `${label} ${key}`).toBe(type);
      }
    }
    // Responses only gain fields: the old comment/work item keys are all still there.
    const comment = await t.call("hangar_add_comment", { work_item: "HGR-5", body: "keys", response_format: "json" });
    expect(Object.keys(comment.structuredContent)).toEqual(
      expect.arrayContaining(["id", "comment", "actor", "created_at", "updated_at", "work_item"])
    );
    const got = await t.call("hangar_get_work_item", { work_item: "HGR-5", response_format: "json" });
    expect(Object.keys(got.structuredContent)).toEqual(
      expect.arrayContaining([
        "id",
        "identifier",
        "project",
        "name",
        "description",
        "priority",
        "state",
        "assignees",
        "labels",
        "parent",
        "created_at",
        "updated_at",
        "completed_at",
        "target_date",
        "start_date",
      ])
    );
  });

  it("tells clients what a 401 means", async () => {
    const config = testConfig();
    const server = createHangarServer(config, new HangarClient(config, callerFor(WRITER), { fetch: fetch }), {
      principal: WRITER,
    });
    const text = JSON.stringify(
      (server.server as unknown as { _instructions?: string })._instructions ?? (server as any).server?._instructions
    );
    expect(text).toContain("dumont-code mcp auth hangar");
    expect(text).toContain("401");
    expect(text).toMatch(/no token/);
  });
});

describe("read redaction keys", () => {
  const phrase =
    'Validar o vinculo "assigned equipment": todo equipment apontado por um driver precisa existir como registro.';

  it("leaves natural text after a quoted key with a space alone", () => {
    expect(redactText(phrase)).toBe(phrase);
  });

  it("still redacts real sensitive keys, including ip keys", () => {
    expect(redactText('{"password": abc} x')).not.toContain("abc");
    expect(redactText("token=xyz rest")).not.toContain("xyz");
    expect(redactText("authorization: Bearer abc.def.ghi")).not.toContain("abc.def");
    expect(redactText("client_ip: secretvalue")).not.toContain("secretvalue");
    expect(redactText("clientIp=hidden1")).not.toContain("hidden1");
    expect(redactText("ipAddress: hidden2")).not.toContain("hidden2");
    expect(redactText("IPAddress: hidden3")).not.toContain("hidden3");
    expect(redactText("IpAddress: hidden4")).not.toContain("hidden4");
    expect(redactText("ipaddress: hidden5")).not.toContain("hidden5");
    expect(redactText("ipAddr: hidden6")).not.toContain("hidden6");
    expect(redactText("ipv4: hidden7")).not.toContain("hidden7");
    expect(redactText("ipv6: hidden8")).not.toContain("hidden8");
    expect(redactText("IPV4: hidden9")).not.toContain("hidden9");
    expect(redactText("ip4: hidden10")).not.toContain("hidden10");
    expect(redactText("ip_addr: hidden11")).not.toContain("hidden11");
    expect(redactText("sourceIP: hidden12")).not.toContain("hidden12");
    expect(redactText("x-real-ip: hidden13")).not.toContain("hidden13");
    expect(redactText("clientIPAddress: hidden14")).not.toContain("hidden14");
    expect(redactText("zip: 2000")).toContain("2000");
    expect(redactText("description: plain words")).toContain("plain words");
    expect(redactText("ip: hidden2")).not.toContain("hidden2");
  });
});
