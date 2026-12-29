import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, expect, test, vi } from "vitest";
import { Severity } from "../components/ui.jsx";
import { request } from "../services/api.js";

afterEach(() => vi.unstubAllGlobals());

test("severity badge shows the level in words", () => {
  expect(renderToStaticMarkup(<Severity level="critical" />)).toContain("critical");
});

test("requests go to the /api path", async () => {
  const fetchMock = vi.fn().mockResolvedValue({ ok: true, json: async () => [] });
  vi.stubGlobal("fetch", fetchMock);
  await request("/alerts");
  expect(fetchMock.mock.calls[0][0]).toBe("/api/alerts");
});

test("backend error messages reach the screen", async () => {
  vi.stubGlobal("fetch", vi.fn().mockResolvedValue({
    ok: false, status: 409, json: async () => ({ detail: "A decision has already been recorded" }),
  }));
  await expect(request("/incidents/1/approve")).rejects.toThrow("already been recorded");
});
