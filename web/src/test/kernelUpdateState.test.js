import { expect, it } from "vitest";
import { nextKernelAction } from "../pages/hosts/kernelUpdateState.js";

const update = { target: 2, release: 3, job: { status: "built", version: 4 } };

it("keeps a prerelease rollout ahead of review and approved releases", () => {
  expect(nextKernelAction(1, { ...update, target: -1 })).toBe("prerelease");
});

it("reviews a newer built job even when an approved release is available", () => {
  expect(nextKernelAction(1, update)).toBe("review");
});

it("applies an already-approved release ahead of waiting for a job or an older target", () => {
  expect(nextKernelAction(1, { ...update, release: 4 })).toBe("apply");
});

const current = { target: 1, release: 1, latest: "6.8.0-52.53", behind: false };
const now = "2026-01-01T12:00:00Z";

it.each([
  ["await-apply", { target: 2, upstream: { outside: true } }],
  ["purge", { upstream: { outside: true }, job: { status: "running" } }],
  ["await-job", { job: { status: "running" }, upstream: { problem: "fetch failed" } }],
  ["retry", { upstream: { problem: "fetch failed", refresh_requested_at: now } }],
  ["requested", { upstream: { refresh_requested_at: now, refresh_taken_at: now } }],
  ["rebuild", { behind: true, upstream: { collected_tag: "Ubuntu-6.8.0-52.53" } }],
  ["build", { behind: true, upstream: { collected_tag: "Ubuntu-6.8.0-51.52" } }],
  ["build", { latest: "" }],
  [null, {}],
])("returns %s for %j", (expected, state) => {
  expect(nextKernelAction(1, { ...current, ...state }, now)).toBe(expected);
});

it.each([
  [14, "collecting"],
  [15, "build"],
  [16, "build"],
])("handles a collection started %i minutes ago", (minutes, expected) => {
  const takenAt = new Date(Date.parse(now) - minutes * 60_000).toISOString();
  const state = { ...current, behind: true, upstream: { refresh_taken_at: takenAt } };
  expect(nextKernelAction(1, state, now)).toBe(expected);
});
