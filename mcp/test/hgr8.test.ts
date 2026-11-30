import { InMemoryTransport, type JSONRPCMessage } from "@modelcontextprotocol/server";
import { afterEach, describe, expect, it } from "vitest";
import { HangarClient } from "../src/client.js";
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

function plane(seen: Seen[], options: { now?: () => number } = {}) {
  const comments: Array<Record<string, unknown>> = [];
  let nextComment = 1;
  const fetcher = async (input: string | URL, init?: RequestInit): Promise<Response> => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const body = init?.body ? (JSON.parse(String(init.body)) as Record<string, unknown>) : undefined;
    seen.push({ method, url, ...(body ? { body } : {}) });
    const path = url.pathname;
    const page = (results: unknown[]) => jsonResponse({ results, next_page_results: false, next_cursor: null });
    if (path === "/api/v1/users/me/") return jsonResponse({ id: ME_USER_ID, display_name: "Me" });
    if (method === "POST" && path.endsWith("/comments/")) {
      const dup = comments.find((c) => c.external_id && c.external_id === body?.external_id);
      if (dup) return jsonResponse({ error: "exists", id: dup.id }, 409);
      const record = {
        id: `c0ffee00-0000-4000-8000-${String(nextComment++).padStart(12, "0")}`,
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
      const issues = ITEMS.filter((i) => i.name.toLowerCase().includes(q)).map((i) => ({
        name: i.name,
        id: i.id,
        sequence_id: i.sequence_id,
        project__identifier: "HGR",
        project_id: PROJECT_HGR,
      }));
      return jsonResponse({ issues });
    }
    const byIdentifier = /\/work-items\/HGR-(\d+)\/$/.exec(path);
    if (byIdentifier) {
      const found = ITEMS.find((i) => i.sequence_id === Number(byIdentifier[1]));
      return found ? jsonResponse(found) : jsonResponse({ error: "nf" }, 404);
    }
    if (path.endsWith("/comments/")) return page(comments);
    const comment = /\/comments\/([^/]+)\/$/.exec(path);
    if (comment) return jsonResponse(comments.find((c) => c.id === comment[1]) ?? {}, comments.length ? 200 : 404);
    const detail = /\/issues\/([0-9a-f-]{36})\/$/.exec(path);
    if (detail) {
      const found = ITEMS.find((i) => i.id === detail[1]);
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

function client(seen: Seen[], now?: () => number) {
  const config = testConfig({ allowedProjects: ["HGR"] });
  const fake = plane(seen, now ? { now } : {});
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
  it("returns the existing comment for the same text within 10 minutes", async () => {
    const seen: Seen[] = [];
    let now = Date.parse("2026-11-30T12:00:00Z");
    const { hangar, fake } = client(seen, () => now);
    const project = await hangar.resolveProject("HGR");
    const first = await hangar.addComment(project, ID1, "<p>hi</p><p>— via MCP</p>");
    expect(first.replayed).toBe(false);
    now += 9 * 60_000; // crosses a bucket boundary: the look-back still finds it
    const again = await hangar.addComment(project, ID1, "<p>hi</p><p>— via MCP</p>");
    expect(again.replayed).toBe(true);
    expect(again.record.id).toBe(first.record.id);
    expect(fake.comments).toHaveLength(1);
    now += 2 * 60_000; // 11 minutes after the first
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

// ------------------------------------------------------------ tool level
const open: Array<() => Promise<void>> = [];
afterEach(async () => {
  await Promise.all(open.splice(0).map((close) => close()));
});

async function tools(seen: Seen[]) {
  const config = testConfig({ allowedProjects: ["HGR"] });
  const fake = plane(seen);
  const server = createHangarServer(config, new HangarClient(config, callerFor(WRITER), { fetch: fake.fetcher }), {
    principal: WRITER,
    audit: () => {},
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
    const conflict = await t.call("hangar_add_comment", { work_item: "HGR-5", body: "a", comment: "b" });
    expect(conflict.isError).toBe(true);
    expect(t.fake.comments).toHaveLength(2);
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
    for (const [name, args] of calls) {
      // Sequential on purpose: the fake keeps state between calls.
      // oxlint-disable-next-line no-await-in-loop
      const result = await t.call(name, args);
      expect(result.isError, `${name} ${JSON.stringify(args)}`).toBeUndefined();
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
