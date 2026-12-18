import { render, screen } from "@testing-library/react";
import { expect, it } from "vitest";
import BuildHistory from "../pages/patches/BuildHistory.jsx";
import { CommitDetails } from "../pages/patches/CommitDetails.jsx";

it("비교 모드와 시험 전용 통과 기록을 패치 등록으로 표시하지 않는다", () => {
  const at = new Date().toISOString();
  const trials = [
    { at, result: "passed", channel: "trial", title: "fix", fix: "a".repeat(40), cves: ["CVE-2026-23272"] },
    { at, result: "summary", stage: "summary", comparison: true, title: "버전 비교",
      counts: { files: 30, candidates: 5, mapped: 4, missing: 1, eligible: 2 } },
  ];
  render(<BuildHistory kernel="debian" jobs={[]} now={at} trials={trials} />);
  expect(screen.getByText("시험 전용")).toBeTruthy();
  expect(screen.getByText("비교 모드")).toBeTruthy();
  expect(screen.getByText(/파일 후보 30건 · 커밋 후보 5건/)).toBeTruthy();
  expect(screen.getByText(/누락 1건/)).toBeTruthy();
  expect(screen.queryByText(/패치 등록/)).toBeNull();
});

it("릴리스와 실제 수정 커밋의 근거를 구분한다", () => {
  const fix = "a".repeat(40);
  render(<CommitDetails patch={{ debian_commit: { fix, stable_tag: "v6.1.177", units: [{ sha: fix }] } }} />);
  expect(screen.getByText(fix)).toBeTruthy();
  expect(screen.getByText(/v6.1.177/)).toBeTruthy();
});
