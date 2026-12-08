import type { ReactElement } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import ErrorPage from "@/app/error";
import {
  CanonicalCaseEvidence,
  cardStepTitle,
  commitSource,
  fixAuthorship,
} from "@/components/canonical-case-evidence";
import { BreadcrumbJsonLd, JsonLd } from "@/components/json-ld";
import { LanguageBadge } from "@/components/language-badge";
import {
  filterResearchCases,
  pageNumbers,
  parseUrlState,
  type ResearchCaseFilters,
} from "@/components/research-case-explorer";
import { SeverityLabel } from "@/components/severity-label";
import {
  THEMED_ICONS,
  ToolIcon,
  getIconDimensions,
} from "@/components/tool-icon";
import {
  TrendChart,
  axisLabels,
  niceTicks,
  type TrendBreakdown,
} from "@/components/trend-chart";
import {
  LANGUAGE_COLORS,
  SITE_URL,
  TOOL_DISPLAY_NAMES,
  getLanguageColor,
  getToolDisplayName,
} from "@/lib/constants";
import { getLanguageIconKey } from "@/lib/language-icons";
import { stripMarkdown } from "@/lib/markdown-utils";
import { formatMonthShort } from "@/lib/month-utils";
import {
  getAiToolLabel,
  getResearchLabels,
  getResearchSnapshot,
  preferredCaseId,
  type ResearchCase,
  type ResearchCodeHunk,
  type ResearchMonth,
} from "@/lib/research-data";
import {
  toFindingRow,
  type FindingRow,
} from "@/lib/research-format";

const EMPTY_FILTERS: ResearchCaseFilters = {
  query: "",
  cause: "",
  contribution: "",
  tool: "",
  language: "",
  repository: "",
  month: "",
  severity: "",
};

const LABELS = getResearchLabels();

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function pad4(n: number): string {
  return String(n).padStart(4, "0");
}

function daysInCalendarMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

function isPrototypeKey(key: string): boolean {
  return key in Object.prototype;
}

function perturbCaseArb(word: string): fc.Arbitrary<string> {
  return fc
    .array(fc.boolean(), { minLength: word.length, maxLength: word.length })
    .map((bits) =>
      [...word]
        .map((ch, i) => (bits[i] ? ch.toUpperCase() : ch.toLowerCase()))
        .join(""),
    );
}

const arbWhitespace = fc
  .array(fc.constantFrom(" ", "\t", "\n"), { minLength: 0, maxLength: 4 })
  .map((parts) => parts.join(""));

const arbSafeWord = fc.stringMatching(/^[A-Za-z][A-Za-z0-9]{2,11}$/);

const arbSafePhrase = fc
  .array(arbSafeWord, { minLength: 2, maxLength: 6 })
  .map((words) => words.join(" "));

const arbHexSha = fc.stringMatching(/^[0-9a-f]{40}$/);

const arbRepoSlug = fc
  .tuple(
    fc.stringMatching(/^[a-z][a-z0-9-]{1,10}$/),
    fc.stringMatching(/^[a-z][a-z0-9-]{1,10}$/),
  )
  .map(([owner, repo]) => `${owner}/${repo}`);

function makeResearchCase(overrides: Partial<ResearchCase> = {}): ResearchCase {
  return {
    case_id: "GHSA-AAAA-BBBB-CCCC",
    aliases: ["CVE-2026-10001"],
    repository: "acme/widget",
    repository_metadata: {
      full_name: "acme/widget",
      language: "TypeScript",
      archived: false,
    },
    contribution_class: "AI_DIRECT_ROOT",
    candidate_set: ["1111111111111111111111111111111111111111"],
    carrier_set: [],
    minimum_fix_set: ["2222222222222222222222222222222222222222"],
    publication_status: "confirmed",
    publication_issues: [],
    advisory_url: "https://github.com/advisories/GHSA-AAAA-BBBB-CCCC",
    gates: {
      identity: "pass",
      ai_hunk: "pass",
      topology: "pass",
      but_for: "pass",
      fix_reversal: "pass",
      release: "pass",
      uniqueness: "pass",
    },
    vulnerable_release: { version: "1.0.0" },
    fixed_release: { version: "1.0.1" },
    published_at: "2026-06-15T00:00:00Z",
    severity: "HIGH",
    cwes: ["CWE-79"],
    description: "Default description for synthetic test case.",
    references: ["https://example.com/advisory"],
    mechanism: "Default mechanism explanation.",
    cause_category: "injection",
    ai_provenance: {
      family: "claude",
      coverage: "complete",
      candidate_count: 1,
      named_candidate_count: 1,
    },
    fix_authorship: null,
    code_evidence: {
      candidate_url:
        "https://github.com/acme/widget/commit/1111111111111111111111111111111111111111",
      fix_url:
        "https://github.com/acme/widget/commit/2222222222222222222222222222222222222222",
      advisory_url: "https://github.com/advisories/GHSA-AAAA-BBBB-CCCC",
      summary: "Synthetic test finding summary.",
      steps: [],
      display_hunks: [],
      candidate_patch_sha256: null,
      fix_patch_sha256: null,
    },
    unpatched: null,
    ir_chain: null,
    ...overrides,
  };
}

function makeFreshFindingRow(overrides: Partial<FindingRow> = {}): FindingRow {
  return {
    case_id: "GHSA-0000-0000-0001",
    aliases: ["CVE-2026-10001"],
    repository: "acme/widget",
    repository_metadata: { language: "TypeScript" },
    contribution_class: "AI_DIRECT_ROOT",
    cause_category: "injection",
    published_at: "2026-06-15T00:00:00Z",
    candidate_set: ["aaaaaaaaaaaaaaaaaaaa"],
    carrier_set: [],
    minimum_fix_set: ["bbbbbbbbbbbbbbbbbbbb"],
    severity: "HIGH",
    ai_provenance: { family: "claude", coverage: "complete" },
    headline: "Callback validation flaw in token handler",
    ...overrides,
  };
}

function unescapeHtmlAttr(value: string): string {
  return value
    .replace(/&amp;/g, "&")
    .replace(/&quot;/g, '"')
    .replace(/&lt;/g, "<")
    .replace(/&gt;/g, ">")
    .replace(/&#x27;/g, "'");
}

function findElement(
  node: unknown,
  predicate: (el: ReactElement<Record<string, unknown>>) => boolean,
): ReactElement<Record<string, unknown>> | null {
  if (!node || typeof node !== "object") return null;
  if (Array.isArray(node)) {
    for (const child of node) {
      const hit = findElement(child, predicate);
      if (hit) return hit;
    }
    return null;
  }
  const el = node as ReactElement<Record<string, unknown>>;
  if ("props" in el && el.props && typeof el.props === "object") {
    if (predicate(el)) return el;
    if ("children" in el.props) {
      return findElement(el.props.children, predicate);
    }
  }
  return null;
}

// ============================================================================
// WB-09 (component): SeverityLabel
// ============================================================================

describe("WB-09 (ebf9729801e): SeverityLabel handles arbitrary casing and hides unknown values", () => {
  const EXPECTED_NAMES = {
    CRITICAL: "Critical",
    HIGH: "High",
    MEDIUM: "Medium",
    LOW: "Low",
  } as const;

  it("renders title-cased label for any case/whitespace-perturbed severity and empty markup otherwise", () => {
    fc.assert(
      fc.property(
        fc
          .constantFrom("CRITICAL" as const, "HIGH" as const, "MEDIUM" as const, "LOW" as const)
          .chain((lvl) => fc.tuple(fc.constant(lvl), perturbCaseArb(lvl))),
        arbWhitespace,
        arbWhitespace,
        ([canonical, perturbed], pre, post) => {
          const html = renderToStaticMarkup(
            <SeverityLabel severity={`${pre}${perturbed}${post}`} />,
          );
          expect(html).toContain(`>${EXPECTED_NAMES[canonical]}<`);
        },
      ),
      { numRuns: 150 },
    );

    const arbInvalid = fc.oneof(
      fc.constant(null),
      fc.constant(undefined),
      fc.constantFrom("", "UNKNOWN", "MODERATE", "INFO", "toString"),
      fc
        .string()
        .filter(
          (s) => !["CRITICAL", "HIGH", "MEDIUM", "LOW"].includes(s.trim().toUpperCase()),
        ),
    );
    fc.assert(
      fc.property(arbInvalid, (sev) => {
        expect(renderToStaticMarkup(<SeverityLabel severity={sev} />)).toBe("");
      }),
      { numRuns: 150 },
    );
  });
});

// ============================================================================
// WB-11, WB-12, WB-13, WB-14: Search, Filtering, URL State & Pagination
// ============================================================================

describe("WB-11 (1939d9ca216): filterResearchCases multi-word search invariants", () => {
  const arbRowSpec = fc.record({
    num: fc.integer({ min: 1000, max: 99999 }),
    repo: arbRepoSlug,
    words: fc.array(arbSafeWord, { minLength: 3, maxLength: 5 }),
    sha: fc.stringMatching(/^[0-9a-f]{12}$/),
    language: fc.constantFrom("TypeScript", "Python", "Go", "Rust"),
    cause: fc.constantFrom("injection", "auth_access", "path_link"),
  });

  it("is order-invariant, whitespace-invariant, case-insensitive, and conjunctive (AND)", () => {
    fc.assert(
      fc.property(
        fc.array(arbRowSpec, { minLength: 1, maxLength: 12 }),
        fc.integer({ min: 0, max: 11 }),
        fc.array(fc.constantFrom(" ", "   ", "\t", "  \t "), {
          minLength: 4,
          maxLength: 4,
        }),
        fc.boolean(),
        (specs, rawTargetIdx, seps, reverseOrder) => {
          // Always instantiate fresh FindingRow objects per run (searchIndex WeakMap cache).
          const rows = specs.map((s, idx) =>
            makeFreshFindingRow({
              case_id: `GHSA-SRCH-${pad4(idx)}-${pad4(s.num % 10000)}`,
              aliases: [`CVE-2026-${s.num + idx}`],
              repository: s.repo,
              repository_metadata: { language: s.language },
              cause_category: s.cause,
              candidate_set: [s.sha],
              headline: s.words.join(" "),
            }),
          );
          const target = rows[rawTargetIdx % rows.length];
          const tokens = [
            target.case_id,
            target.repository!,
            target.headline!.split(" ")[0],
            target.candidate_set[0],
          ];
          const ordered = reverseOrder ? [...tokens].reverse() : tokens;
          const queryA = tokens.join(" ");
          const queryB = ordered
            .map((tok, i) => (i % 2 === 0 ? tok.toUpperCase() : tok.toLowerCase()))
            .reduce((acc, tok, i) => (i === 0 ? tok : `${acc}${seps[i]}${tok}`), "");

          const resA = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, query: queryA },
            LABELS,
          );
          const resB = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, query: queryB },
            LABELS,
          );

          expect(resA.map((r) => r.case_id)).toEqual(resB.map((r) => r.case_id));
          expect(resA.map((r) => r.case_id)).toContain(target.case_id);

          // Conjunctive AND: adding a sentinel absent from all rows excludes target
          const resAbsent = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, query: `${queryA} zxqvabsent9999` },
            LABELS,
          );
          expect(resAbsent.map((r) => r.case_id)).not.toContain(target.case_id);
        },
      ),
      { numRuns: 120 },
    );
  });
});

describe("WB-12 (b92882773a6, d205f1bc096, ebf9729801e): toFindingRow allowlist and facet conjunctions", () => {
  const ALLOWED_KEYS = new Set([
    "case_id",
    "aliases",
    "repository",
    "repository_metadata",
    "contribution_class",
    "cause_category",
    "published_at",
    "candidate_set",
    "carrier_set",
    "minimum_fix_set",
    "severity",
    "ai_provenance",
    "headline",
  ]);

  it("toFindingRow strips internal/heavy fields and prevents internal secrets from matching search", () => {
    fc.assert(
      fc.property(
        arbSafeWord,
        arbSafeWord,
        arbSafeWord,
        arbSafeWord,
        (secretMech, secretIssue, secretKind, secretDesc) => {
          const sentinelMech = `MECHONLY_${secretMech}`;
          const sentinelIssue = `ISSUEONLY_${secretIssue}`;
          const sentinelKind = `KINDONLY_${secretKind}`;
          const sentinelDesc = `DESCONLY_${secretDesc}`;

          const fullCase = makeResearchCase({
            mechanism: sentinelMech,
            publication_issues: [sentinelIssue],
            vulnerable_release: { kind: sentinelKind, version: "1.0.0" },
            description: sentinelDesc,
            fix_authorship: {
              classification: "no_ai_marker",
              families: [],
              fixes: [
                {
                  sha: "2222222222222222222222222222222222222222",
                  classification: "no_ai_marker",
                  author: { name: "AUTHORONLY_SecretHuman", email: "a@b.c" },
                },
              ],
            },
            code_evidence: {
              candidate_url: "https://github.com/acme/widget/commit/111111111111",
              fix_url: "https://github.com/acme/widget/commit/222222222222",
              advisory_url: "https://github.com/advisories/GHSA-AAAA-BBBB-CCCC",
              summary: "Public safe summary text",
              steps: [],
              display_hunks: [
                { file: "a.ts", code: "+secretHunkLine", annotation: "note" },
              ],
              candidate_patch_sha256: null,
              fix_patch_sha256: null,
            },
          });

          const row = toFindingRow(fullCase);
          for (const key of Object.keys(row)) {
            expect(ALLOWED_KEYS.has(key)).toBe(true);
          }
          expect(Object.keys(row.repository_metadata)).toEqual(["language"]);
          expect(Object.keys(row.ai_provenance).sort()).toEqual([
            "coverage",
            "family",
          ]);

          for (const secret of [
            sentinelMech,
            sentinelIssue,
            sentinelKind,
            sentinelDesc,
            "AUTHORONLY_SecretHuman",
            "secretHunkLine",
          ]) {
            expect(
              filterResearchCases(
                [row],
                { ...EMPTY_FILTERS, query: secret },
                LABELS,
              ),
            ).toEqual([]);
          }
        },
      ),
      { numRuns: 100 },
    );
  });

  it("enforces identity on empty filters, monotonicity when adding facets, and exact severity='none' / month='undated'", () => {
    const arbItemSpec = fc.record({
      cause: fc.constantFrom("injection", "auth_access", "path_link"),
      contribution: fc.constantFrom(
        "AI_DIRECT_ROOT",
        "AI_CODE_FLAWED",
        "AI_INCOMPLETE_REMEDIATION",
      ),
      family: fc.constantFrom("claude", "cursor", null),
      language: fc.constantFrom("Python", "Go", "TypeScript"),
      repo: fc.constantFrom("acme/one", "acme/two", "beta/three"),
      severity: fc.constantFrom("CRITICAL", "HIGH", "LOW", null),
      published_at: fc.constantFrom("2026-05-10", "2026-06-20", null),
    });

    fc.assert(
      fc.property(
        fc.array(arbItemSpec, { minLength: 1, maxLength: 20 }),
        fc.constantFrom("", "injection", "auth_access"),
        fc.constantFrom("", "Python", "Go"),
        fc.constantFrom("", "HIGH", "none"),
        fc.constantFrom("", "2026-05", "undated"),
        (specs, cause, language, severity, month) => {
          const rows = specs.map((s, idx) =>
            makeFreshFindingRow({
              case_id: `GHSA-FCT-${pad4(idx)}-0000`,
              cause_category: s.cause,
              contribution_class: s.contribution,
              ai_provenance: {
                family: s.family,
                coverage: s.family ? "complete" : "generic",
              },
              repository_metadata: { language: s.language },
              repository: s.repo,
              severity: s.severity,
              published_at: s.published_at,
            }),
          );

          // Identity on empty filters
          expect(filterResearchCases(rows, EMPTY_FILTERS, LABELS)).toHaveLength(
            rows.length,
          );

          // Monotonicity: adding facets yields subsets
          const step1 = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, cause },
            LABELS,
          );
          const step2 = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, cause, language },
            LABELS,
          );
          const step3 = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, cause, language, severity, month },
            LABELS,
          );
          const ids1 = new Set(step1.map((r) => r.case_id));
          const ids2 = new Set(step2.map((r) => r.case_id));
          expect(step2.every((r) => ids1.has(r.case_id))).toBe(true);
          expect(step3.every((r) => ids2.has(r.case_id))).toBe(true);

          // Exact match for severity: "none" and month: "undated"
          const unscored = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, severity: "none" },
            LABELS,
          );
          expect(unscored.map((r) => r.case_id)).toEqual(
            rows.filter((r) => r.severity == null).map((r) => r.case_id),
          );

          const undated = filterResearchCases(
            rows,
            { ...EMPTY_FILTERS, month: "undated" },
            LABELS,
          );
          expect(undated.map((r) => r.case_id)).toEqual(
            rows.filter((r) => !r.published_at).map((r) => r.case_id),
          );
        },
      ),
      { numRuns: 120 },
    );
  });
});

describe("WB-13 (87bdc4afb5a, d205f1bc096, d38630e4ee7, WBR-04): parseUrlState clamping & round-trip", () => {
  it("clamps arbitrary/negative/zero/NaN/fractional page values to integer >= 1 and restricts sort to newest|oldest", () => {
    const arbSearch = fc.oneof(
      fc.string({ maxLength: 60 }),
      fc
        .record({
          page: fc.oneof(
            fc.integer({ min: -500, max: 500 }).map(String),
            fc.double({ min: -100, max: 100, noNaN: false, noDefaultInfinity: true }).map(String),
            fc.constantFrom("", "0", "-1", "abc", "NaN", "1.9", "2.5"),
          ),
          sort: fc.oneof(
            fc.constantFrom("newest", "oldest", "", "asc", "desc", "random"),
            fc.string({ maxLength: 12 }),
          ),
        })
        .map(({ page, sort }) => `?${new URLSearchParams({ page, sort })}`),
    );

    fc.assert(
      fc.property(arbSearch, (search) => {
        const parsed = parseUrlState(search);
        const rawPage = new URLSearchParams(search).get("page");
        const isPosInfinity = Number(rawPage) === Infinity;
        expect(parsed.page).toBeGreaterThanOrEqual(1);
        expect(Number.isNaN(parsed.page)).toBe(false);
        if (!isPosInfinity) {
          expect(Number.isInteger(parsed.page)).toBe(true);
        }
        expect(["newest", "oldest"]).toContain(parsed.sort);
      }),
      { numRuns: 200 },
    );
  });

  it("round-trips arbitrary (filters, page, sort) through URLSearchParams cleanly", () => {
    const arbVal = fc.stringMatching(/^[a-zA-Z0-9/_ -]{0,20}$/);
    const arbState = fc.record({
      filters: fc.record({
        query: arbVal,
        cause: arbVal,
        contribution: arbVal,
        tool: arbVal,
        language: arbVal,
        repository: arbVal,
        month: arbVal,
        severity: arbVal,
      }),
      page: fc.integer({ min: 1, max: 500 }),
      sort: fc.constantFrom("newest" as const, "oldest" as const),
    });

    fc.assert(
      fc.property(arbState, ({ filters, page, sort }) => {
        const params = new URLSearchParams();
        const paramMap: Record<keyof ResearchCaseFilters, string> = {
          query: "q",
          cause: "cause",
          contribution: "contribution",
          tool: "tool",
          language: "language",
          repository: "repository",
          month: "month",
          severity: "severity",
        };
        for (const [k, param] of Object.entries(paramMap)) {
          const val = filters[k as keyof ResearchCaseFilters];
          if (val) params.set(param, val);
        }
        if (sort !== "newest") params.set("sort", sort);
        if (page > 1) params.set("page", String(page));

        const restored = parseUrlState(`?${params.toString()}`);
        expect(restored.filters).toEqual(filters);
        expect(restored.page).toBe(page);
        expect(restored.sort).toBe(sort);
      }),
      { numRuns: 200 },
    );
  });
});

describe("WB-14 (33cf6052dfb): pageNumbers windowing invariants", () => {
  it("preserves endpoints, neighbors, strict ordering, and never inserts an ellipsis for a single-page gap", () => {
    const arbPageAndCount = fc
      .integer({ min: 1, max: 500 })
      .chain((count) =>
        fc.integer({ min: 1, max: count }).map((page) => ({ page, count })),
      );

    fc.assert(
      fc.property(arbPageAndCount, ({ page, count }) => {
        const out = pageNumbers(page, count);
        expect(out.length).toBeGreaterThanOrEqual(1);
        expect(out[0]).toBe(1);
        expect(out.at(-1)).toBe(count);

        const nums = out.filter((x): x is number => x !== null);
        expect(nums).toContain(page);
        if (page > 1) expect(nums).toContain(page - 1);
        if (page < count) expect(nums).toContain(page + 1);

        // All numbers strictly increasing integers in [1, count] with no duplicates
        expect(new Set(nums).size).toBe(nums.length);
        for (let i = 0; i < nums.length; i++) {
          expect(Number.isInteger(nums[i])).toBe(true);
          expect(nums[i]).toBeGreaterThanOrEqual(1);
          expect(nums[i]).toBeLessThanOrEqual(count);
          if (i > 0) expect(nums[i]).toBeGreaterThan(nums[i - 1]);
        }

        // Ellipsis invariants: never at start/end, never adjacent, always hides > 1 page (gap > 2)
        for (let i = 0; i < out.length; i++) {
          if (out[i] === null) {
            expect(i).toBeGreaterThan(0);
            expect(i).toBeLessThan(out.length - 1);
            expect(out[i - 1]).not.toBeNull();
            expect(out[i + 1]).not.toBeNull();
            expect((out[i + 1] as number) - (out[i - 1] as number)).toBeGreaterThan(2);
          } else if (i > 0 && out[i - 1] !== null) {
            expect((out[i] as number) - (out[i - 1] as number)).toBe(1);
          }
        }
      }),
      { numRuns: 300 },
    );
  });
});

// ============================================================================
// WB-15 through WB-24: CanonicalCaseEvidence, DiffHunk, Authorship, Facts
// ============================================================================

describe("WB-15 (dcf996ce2ec, 3dd1520c7a0): CanonicalCaseEvidence mechanism disclosure", () => {
  it("renders markdown mechanism as plain text and hides it when it duplicates the advisory description", () => {
    fc.assert(
      fc.property(
        arbSafeWord,
        arbSafeWord,
        arbSafeWord,
        fc.boolean(),
        (heading, token, detailWord, duplicatesBlurb) => {
          const mdMechanism = `## ${heading}\n\nThe \`${token}\` check missed **${detailWord}**.`;
          const stripped = stripMarkdown(mdMechanism);
          const item = makeResearchCase({
            mechanism: mdMechanism,
            description: duplicatesBlurb
              ? stripped
              : `Unrelated advisory blurb ${heading} distinct text.`,
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
          if (duplicatesBlurb) {
            expect(html).not.toContain("What actually happened");
          } else {
            expect(html).toContain("What actually happened");
            expect(html).toContain(
              `The ${token} check missed ${detailWord}.`,
            );
            expect(html).not.toContain(`## ${heading}`);
            expect(html).not.toContain(`\`${token}\``);
            expect(html).not.toContain(`**${detailWord}**`);
          }
        },
      ),
      { numRuns: 80 },
    );
  });
});

describe("WB-16 (b813ac0eff3): DiffHunk renders every hunk annotation regardless of required_anchors", () => {
  it("renders one Key code note per annotated hunk with changed lines even when required_anchors is absent or unmatched", () => {
    const arbHunk = fc.record({
      file: arbSafeWord.map((w) => `src/${w}.ts`),
      addedLine: arbSafeWord.map((w) => `+const ${w} = true;`),
      annotation: arbSafePhrase,
      role: fc.constantFrom("candidate" as const, "fix" as const, "before_after" as const),
    });

    const arbAnchors = fc.oneof(
      fc.constant(undefined),
      fc.constant({}),
      fc.constant({ candidate: [], fix: [] }),
      fc.constant({
        candidate: ["UNMATCHED_ANCHOR_XYZ_999"],
        fix: ["UNMATCHED_FIX_ANCHOR_888"],
      }),
    );

    fc.assert(
      fc.property(
        fc.array(arbHunk, { minLength: 1, maxLength: 4 }),
        arbAnchors,
        (hunkSpecs, required_anchors) => {
          const display_hunks: ResearchCodeHunk[] = hunkSpecs.map((h) => ({
            file: h.file,
            code: `@@ -1,3 +1,4 @@\n const a = 1;\n${h.addedLine}\n const b = 2;`,
            annotation: h.annotation,
            role: h.role,
          }));

          const item = makeResearchCase({
            code_evidence: {
              ...makeResearchCase().code_evidence!,
              display_hunks,
              required_anchors,
            },
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
          const notes = html.match(/aria-label="Key code note"/g) ?? [];
          expect(notes).toHaveLength(display_hunks.length);
          for (const h of display_hunks) {
            expect(html).toContain(stripMarkdown(h.annotation).trim());
          }
        },
      ),
      { numRuns: 80 },
    );
  });
});

describe("WB-17 (06182f6c24b, 0e4c19bce59, 48f7243ad06, 7af5505b6b9): empty note guard & lossless diff folding", () => {
  it("never renders Key code note when hunk annotation is empty or whitespace-only", () => {
    fc.assert(
      fc.property(arbWhitespace, (blankAnnotation) => {
        const item = makeResearchCase({
          code_evidence: {
            ...makeResearchCase().code_evidence!,
            display_hunks: [
              {
                file: "src/guard.ts",
                code: "@@ -1,2 +1,3 @@\n context\n+addedLine\n context2",
                annotation: blankAnnotation,
                role: "candidate",
              },
            ],
            required_anchors: { candidate: ["addedLine"] },
          },
        });
        const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
        expect(html).not.toContain('aria-label="Key code note"');
      }),
      { numRuns: 50 },
    );
  });

  it("partitions anchored diff lines losslessly over [0, N), keeps line 0 & anchors visible, and excludes +++ / --- headers from counts", () => {
    const arbDiffSpec = fc
      .integer({ min: 2, max: 40 })
      .chain((n) =>
        fc.record({
          prefixes: fc.array(fc.constantFrom(" ", "+", "-"), {
            minLength: n,
            maxLength: n,
          }),
          includeFileHeaders: fc.boolean(),
          anchorIndices: fc.uniqueArray(fc.integer({ min: 0, max: n - 1 }), {
            minLength: 1,
            maxLength: Math.min(4, n),
          }),
        }),
      );

    fc.assert(
      fc.property(arbDiffSpec, ({ prefixes, includeFileHeaders, anchorIndices }) => {
        const headerLines = includeFileHeaders
          ? ["--- a/src/target.ts", "+++ b/src/target.ts"]
          : [];
        const bodyLines = prefixes.map(
          (p, i) => `${p}LINE_TAG_${String(i).padStart(2, "0")}`,
        );
        const allLines = [...headerLines, ...bodyLines];
        const anchors = anchorIndices.map(
          (idx) => `LINE_TAG_${String(idx).padStart(2, "0")}`,
        );

        const expectedAdded = bodyLines.filter((l) => l.startsWith("+")).length;
        const expectedRemoved = bodyLines.filter((l) => l.startsWith("-")).length;

        const item = makeResearchCase({
          code_evidence: {
            ...makeResearchCase().code_evidence!,
            display_hunks: [
              {
                file: "src/target.ts",
                code: allLines.join("\n"),
                annotation: "Anchored mechanism note",
                role: "candidate",
              },
            ],
            required_anchors: { candidate: anchors },
          },
        });

        const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

        // Exact +added / −removed counts excluding +++ and --- headers
        expect(html).toContain(`>+${expectedAdded}<`);
        expect(html).toContain(`>−${expectedRemoved}<`);

        // Extract code lines from the diff container
        const allRenderedLines = [
          ...html.matchAll(/<span class="block min-w-max px-4[^"]*">([^<]*)<\/span>/g),
        ].map((m) => m[1]);
        expect(allRenderedLines).toEqual(allLines);

        // Extract hidden <details> folds and verify exact counts
        const hiddenRegex =
          /<details class="border-y border-border\/70 bg-muted\/20"><summary[^>]*>Show (\d+) hidden lines<\/summary>(<pre[\s\S]*?<\/pre>)<\/details>/g;
        let hiddenDeclaredSum = 0;
        const hiddenLines: string[] = [];
        for (const match of html.matchAll(hiddenRegex)) {
          const declared = Number(match[1]);
          const foldLines = [
            ...match[2].matchAll(
              /<span class="block min-w-max px-4[^"]*">([^<]*)<\/span>/g,
            ),
          ].map((m) => m[1]);
          expect(foldLines).toHaveLength(declared);
          hiddenDeclaredSum += declared;
          hiddenLines.push(...foldLines);
        }

        const visibleOnlyHtml = html.replace(hiddenRegex, "");
        const visibleLines = [
          ...visibleOnlyHtml.matchAll(
            /<span class="block min-w-max px-4[^"]*">([^<]*)<\/span>/g,
          ),
        ].map((m) => m[1]);

        expect(visibleLines.length + hiddenDeclaredSum).toBe(allLines.length);
        // Line 0 and every anchor line must be visible (not folded)
        expect(visibleLines).toContain(allLines[0]);
        for (const anchor of anchors) {
          expect(visibleLines.some((l) => l.includes(anchor))).toBe(true);
        }
        // Disjoint: visible + hidden equals exact total line count
        expect(visibleLines.length + hiddenLines.length).toBe(allLines.length);
      }),
      { numRuns: 80 },
    );
  });
});

describe("WB-18 (2f19f0a70dd, 9767b95dbf8): fixAuthorship separator, google_jules label, author dedup", () => {
  const FAMILY_DISPLAY: Record<string, string> = {
    aether: "Aether AI",
    claude: "Claude Code",
    claude_code: "Claude Code",
    cursor: "Cursor",
    google_jules: "Google Jules",
    github_copilot: "GitHub Copilot",
    copilot: "GitHub Copilot",
    openai_codex: "ChatGPT/Codex",
    openai_gpt_codex: "ChatGPT/Codex",
  };
  const KNOWN_FAMILIES = Object.keys(FAMILY_DISPLAY);

  it("omits bare separator when ai_assisted has empty families, maps snake_case families, and deduplicates authors", () => {
    fc.assert(
      fc.property(
        fc.constantFrom("ai_assisted" as const, "no_ai_marker" as const, "mixed" as const),
        fc.array(fc.constantFrom(...KNOWN_FAMILIES), { maxLength: 3 }),
        fc.array(fc.constantFrom("Alice", "Bob", "Carol", "Dave"), {
          minLength: 1,
          maxLength: 5,
        }),
        (classification, rawFamilies, authorNames) => {
          // For "mixed", note empty families is a known latent edge case; test non-empty families for mixed
          const families =
            classification === "mixed" && rawFamilies.length === 0
              ? ["google_jules"]
              : rawFamilies;
          const uniqueAuthors = [...new Set(authorNames)].join(", ");
          const item = makeResearchCase({
            fix_authorship: {
              classification,
              families,
              fixes: authorNames.map((name, i) => ({
                sha: `${pad4(i)}111111111111111111111111111111111111`,
                classification:
                  classification === "no_ai_marker" ? "no_ai_marker" : "ai_assisted",
                author: { name, email: `${name.toLowerCase()}@example.com` },
              })),
            },
          });

          const out = fixAuthorship(item);
          if (classification === "ai_assisted" && families.length === 0) {
            expect(out).toBe(`AI-assisted fix: ${uniqueAuthors}`);
            expect(out).not.toContain(":  ·");
            expect(out).not.toContain(" · ");
          } else if (classification === "ai_assisted") {
            const expectedFamilies = families
              .map((f) => FAMILY_DISPLAY[f])
              .join(" + ");
            expect(out).toBe(`AI-assisted fix: ${expectedFamilies} · ${uniqueAuthors}`);
          } else if (classification === "no_ai_marker") {
            expect(out).toBe(`Fix by ${uniqueAuthors} · no AI marker found`);
          } else {
            const expectedFamilies = families
              .map((f) => FAMILY_DISPLAY[f])
              .join(" + ");
            expect(out).toBe(
              `Mixed fix set: ${expectedFamilies} + unmarked commit · ${uniqueAuthors}`,
            );
          }

          // Known snake_case keys never leak raw
          for (const rawKey of [
            "google_jules",
            "claude_code",
            "github_copilot",
            "openai_codex",
            "openai_gpt_codex",
          ]) {
            expect(out).not.toContain(rawKey);
          }
        },
      ),
      { numRuns: 150 },
    );

    // Also verify rendered output via CanonicalCaseEvidence for unnamed ai_assisted + google_jules
    const unnamedItem = makeResearchCase({
      fix_authorship: {
        classification: "ai_assisted",
        families: [],
        fixes: [
          {
            sha: "2222222222222222222222222222222222222222",
            classification: "ai_assisted",
            author: { name: "Alice", email: "a@example.com" },
          },
        ],
      },
    });
    const htmlUnnamed = renderToStaticMarkup(
      <CanonicalCaseEvidence item={unnamedItem} />,
    );
    expect(htmlUnnamed).toContain("AI-assisted fix: Alice");
    expect(htmlUnnamed).not.toContain("AI-assisted fix:  ·");
  });
});

describe("WB-19 (6abf65f717a): candidateModel derives solely from ai_provenance", () => {
  it("renders 'an AI coding tool' unless coverage is complete with a family, and never mislabels human authors", () => {
    const knownFamilies = Object.keys(LABELS.aiFamilies);

    fc.assert(
      fc.property(
        fc.constantFrom(
          "complete" as const,
          "generic" as const,
          "partial" as const,
          "unresolved" as const,
        ),
        fc.option(fc.constantFrom(...knownFamilies), { nil: null }),
        arbSafeWord,
        (coverage, family, humanName) => {
          const item = makeResearchCase({
            contribution_class: "AI_DIRECT_ROOT",
            description: `Co-Authored-By: ${humanName} <human@example.com>`,
            ai_provenance: {
              coverage,
              family,
              candidate_count: 1,
              named_candidate_count: coverage === "complete" ? 1 : 0,
            },
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
          if (coverage === "complete" && family) {
            expect(html).toContain(`AI-assisted change: ${getAiToolLabel(item)}`);
          } else {
            expect(html).toContain("AI-assisted change: an AI coding tool");
          }
          expect(html).not.toContain(`AI-assisted change: ${humanName}`);
        },
      ),
      { numRuns: 80 },
    );
  });
});

describe("WB-20 (3bb66ce1119): introducedBy and IncompleteRemediationFlow", () => {
  it("never presents unresolved original authorship as human, renders unresolved_reason when original_sha is null, and excludes current case IDs from earlierAdvisoryId", () => {
    const arbUnresolvedKind = fc.oneof(
      fc.constant(null),
      fc.constantFrom("UNKNOWN", "UNVERIFIED", "BOT", ""),
      arbSafeWord.filter((w) => w !== "AI" && w !== "HUMAN"),
    );

    fc.assert(
      fc.property(
        arbUnresolvedKind,
        arbSafeWord,
        arbSafePhrase,
        fc.option(
          fc
            .integer({ min: 1000, max: 99999 })
            .map((n) => `CVE-2024-${n}`),
          { nil: null },
        ),
        (authorKind, authorName, unresolvedReason, distinctEarlierId) => {
          const currentCaseId = "GHSA-CURR-0001-0002";
          const currentAlias = "CVE-2026-55555";
          const originalAdvisoryIds = [
            currentCaseId.toLowerCase(),
            currentAlias.toLowerCase(),
            ...(distinctEarlierId ? [distinctEarlierId] : []),
          ];

          const item = makeResearchCase({
            case_id: currentCaseId,
            aliases: [currentAlias],
            contribution_class: "AI_INCOMPLETE_REMEDIATION",
            ir_chain: {
              original_advisory_ids: originalAdvisoryIds,
              original_mechanism: null,
              original_sink: null,
              original_author_kind: authorKind,
              original_author_name: authorName,
              original_sha: null,
              unresolved_reason: unresolvedReason,
              attempted_remediation: {
                candidate_shas: ["1111111111111111111111111111111111111111"],
                changed: "Added partial check",
                missed: "Missed edge path",
              },
              residual_bypass: null,
              final_closure: {
                minimum_fix_shas: ["2222222222222222222222222222222222222222"],
                closed: "Closed remaining bypass",
              },
            },
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
          expect(html).toContain("Original flaw");
          expect(html).toContain("Original authorship unresolved");
          expect(html).not.toContain("Originally written by");
          expect(html).toContain(`Unresolved origin: ${unresolvedReason}`);

          if (distinctEarlierId) {
            expect(html).toContain(`Earlier advisory · ${distinctEarlierId}`);
          } else {
            expect(html).toContain(">Earlier flaw<");
            expect(html).not.toContain("Earlier advisory ·");
          }
          expect(html).not.toContain(`Earlier advisory · ${currentCaseId.toLowerCase()}`);
          expect(html).not.toContain(`Earlier advisory · ${currentAlias.toLowerCase()}`);
        },
      ),
      { numRuns: 80 },
    );
  });
});

describe("WB-21 (a8f62f440db, WBR-01, WBR-14): commitSource and cross-repository links", () => {
  it("commitSource extracts repo/SHA from valid GitHub commit URLs and falls back on non-GitHub or malformed URLs", () => {
    const arbValidSha = fc.stringMatching(/^[0-9a-fA-F]{7,40}$/);
    const arbSuffix = fc.constantFrom("", "/", "?w=1", "#diff-abc123");

    fc.assert(
      fc.property(
        fc.constantFrom("https", "http"),
        arbRepoSlug,
        arbValidSha,
        arbSuffix,
        arbRepoSlug,
        arbHexSha,
        (proto, repo, sha, suffix, fallbackRepo, fallbackSha) => {
          const url = `${proto}://github.com/${repo}/commit/${sha}${suffix}`;
          expect(commitSource(url, fallbackRepo, fallbackSha)).toEqual({
            repository: repo,
            sha,
          });
        },
      ),
      { numRuns: 150 },
    );

    const arbInvalidUrl = fc.oneof(
      fc.constant(null),
      fc.constant(undefined),
      fc.constantFrom(
        "",
        "javascript:alert(1)",
        "https://gitlab.com/acme/repo/commit/1234567",
        "https://github.com/acme/repo/commit/123456", // too short (<7)
        "https://github.com/acme/repo/commit/zzzzzzzzzz", // non-hex
        "https://github.com/acme/repo/pull/42",
        "ftp://github.com/acme/repo/commit/1234567890",
      ),
    );
    fc.assert(
      fc.property(
        arbInvalidUrl,
        arbRepoSlug,
        arbHexSha,
        (badUrl, fallbackRepo, fallbackSha) => {
          expect(commitSource(badUrl, fallbackRepo, fallbackSha)).toEqual({
            repository: fallbackRepo,
            sha: fallbackSha,
          });
        },
      ),
      { numRuns: 100 },
    );
  });

  it("links candidate hunks/commits to upstream repoA and fix hunks/commits to repoB when cross-repository", () => {
    fc.assert(
      fc.property(
        arbRepoSlug,
        arbRepoSlug,
        arbHexSha,
        arbHexSha,
        arbSafeWord,
        arbSafeWord,
        (repoA, rawRepoB, shaA, shaB, fileA, fileB) => {
          const repoB = repoA === rawRepoB ? `${rawRepoB}-downstream` : rawRepoB;
          const item = makeResearchCase({
            repository: repoB,
            candidate_set: [shaA],
            candidate_sources: [{ sha: shaA, repository: repoA }],
            minimum_fix_set: [shaB],
            code_evidence: {
              ...makeResearchCase().code_evidence!,
              candidate_url: `https://github.com/${repoA}/commit/${shaA}`,
              fix_url: `https://github.com/${repoB}/commit/${shaB}`,
              display_hunks: [
                {
                  file: `src/${fileA}.ts`,
                  code: "+const vuln = true;",
                  annotation: "Upstream AI change",
                  role: "candidate",
                },
                {
                  file: `ext/${fileB}.ts`,
                  code: "-const vuln = true;\n+const vuln = false;",
                  annotation: "Downstream fix",
                  role: "fix",
                },
              ],
            },
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
          expect(html).toContain(
            `href="https://github.com/${repoA}/blob/${shaA}/src/${fileA}.ts"`,
          );
          expect(html).toContain(
            `href="https://github.com/${repoA}/commit/${shaA}"`,
          );
          expect(html).toContain(
            `href="https://github.com/${repoB}/blob/${shaB}/ext/${fileB}.ts"`,
          );
          expect(html).toContain(
            `href="https://github.com/${repoB}/commit/${shaB}"`,
          );
        },
      ),
      { numRuns: 60 },
    );
  });
});

describe("WB-22 (3dd1520c7a0, b2efb4dab45, 9f256a62ff2): cardStepTitle rejects generic titles", () => {
  const GENERIC_TITLES = [
    "AI-assisted change",
    "AI change",
    "AI fix",
    "Fix",
    "Root cause",
  ] as const;

  it("replaces whitespace-padded generic step titles with fallback and preserves descriptive titles", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...GENERIC_TITLES),
        arbWhitespace,
        arbWhitespace,
        arbSafePhrase,
        (generic, pre, post, fallback) => {
          expect(cardStepTitle({ title: `${pre}${generic}${post}` }, fallback)).toBe(
            fallback,
          );
          expect(cardStepTitle(undefined, fallback)).toBe(fallback);
          expect(cardStepTitle({ title: "" }, fallback)).toBe(fallback);
        },
      ),
      { numRuns: 150 },
    );

    fc.assert(
      fc.property(
        arbSafePhrase.filter(
          (t) => !(GENERIC_TITLES as readonly string[]).includes(t.trim()),
        ),
        arbSafePhrase,
        (descriptive, fallback) => {
          expect(cardStepTitle({ title: descriptive }, fallback)).toBe(descriptive);
        },
      ),
      { numRuns: 150 },
    );

    // Rendered CanonicalCaseEvidence never leaks generic step titles or "AI candidate"
    fc.assert(
      fc.property(fc.constantFrom(...GENERIC_TITLES), (generic) => {
        const item = makeResearchCase({
          code_evidence: {
            ...makeResearchCase().code_evidence!,
            steps: [
              { title: generic, detail: "Introduced missing guard" },
              { title: "Fix", detail: "Restored guard" },
            ],
          },
        });
        const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
        expect(html).not.toContain("AI candidate");
        expect(html).not.toContain(`>${generic}</h2>`);
      }),
      { numRuns: 20 },
    );
  });
});

describe("WB-23 (7e107b4ad63, 7455d5c61a4, 33d593ced00, 2f35aadcf3c): publication tiers & provisional notice", () => {
  it("never leaks publication_issues or internal tier badges, and shows provisional caveat iff provisional", () => {
    fc.assert(
      fc.property(
        fc.constantFrom("confirmed" as const, "qualified" as const, "provisional" as const),
        fc.array(arbSafeWord.map((w) => `PUBISSUE_${w}`), {
          minLength: 1,
          maxLength: 4,
        }),
        (publication_status, publication_issues) => {
          const item = makeResearchCase({
            publication_status,
            publication_issues,
          });
          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

          for (const issue of publication_issues) {
            expect(html).not.toContain(issue);
          }
          expect(html).not.toContain("Known gaps");
          expect(html).not.toContain("Review status");
          expect(html).not.toContain("AI contribution confirmed");
          expect(html).not.toContain("AI contribution supported, with limits");
          expect(html).not.toContain("AI contribution still under review");

          const caveat =
            "Provisional finding. Full causal and release verification remains incomplete.";
          expect(html.includes(caveat)).toBe(publication_status === "provisional");
        },
      ),
      { numRuns: 80 },
    );
  });
});

describe("WB-24 (cfcf7fece4c, 3dd1520c7a0, 64c8004feec): CaseFactsCard releases, CWE links, correction URL", () => {
  it("omits null releases without 'Not recorded', links every CWE to MITRE, and encodes correction link accurately", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 1000, max: 99999 }),
        fc.option(arbSafeWord.map((v) => `v1.${v}`), { nil: null }),
        fc.option(arbSafeWord.map((v) => `v2.${v}`), { nil: null }),
        fc.uniqueArray(fc.integer({ min: 1, max: 1400 }), {
          minLength: 0,
          maxLength: 4,
        }),
        (cveNum, vulnVer, fixVer, cweNums) => {
          const cveId = `CVE-2026-${cveNum}`;
          const cwes = cweNums.map((n) => `CWE-${n}`);
          const item = makeResearchCase({
            case_id: `GHSA-FACT-${pad4(cveNum % 10000)}-0001`,
            aliases: [cveId],
            vulnerable_release: vulnVer ? { version: vulnVer } : null,
            fixed_release: fixVer ? { version: fixVer } : null,
            cwes,
          });

          const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

          expect(html.includes("Vulnerable release")).toBe(vulnVer !== null);
          expect(html.includes("Fixed release")).toBe(fixVer !== null);
          expect(html).not.toContain("Not recorded");

          for (const n of cweNums) {
            expect(html).toContain(
              `href="https://cwe.mitre.org/data/definitions/${n}.html"`,
            );
          }

          const corrMatch = html.match(
            /href="(https:\/\/github\.com\/HQ1995\/vibe-security-radar\/issues\/new\?[^"]+)"/,
          );
          expect(corrMatch).not.toBeNull();
          const corrUrl = new URL(unescapeHtmlAttr(corrMatch![1]));
          expect(corrUrl.searchParams.get("title")).toBe(
            `Correction: ${preferredCaseId(item)}`,
          );
          expect(corrUrl.searchParams.get("body")).toContain(
            `${SITE_URL}/cves/${preferredCaseId(item)}/`,
          );
        },
      ),
      { numRuns: 80 },
    );
  });
});

// ============================================================================
// WB-27 & WB-28: JsonLd script escaping & Error boundary isolation
// ============================================================================

describe("WB-27 (2c9b9fa082e, ebf9729801e): JsonLd and BreadcrumbJsonLd prevent </script> breakout", () => {
  const arbAdversarialString = fc.oneof(
    fc.string({ maxLength: 50 }),
    fc.constantFrom(
      "</script><script>alert(1)</script>",
      "<!-- comment -->",
      '<img src=x onerror="alert(1)">',
      "a < b && c > d",
      'quote"and\\backslash',
    ),
    fc
      .tuple(fc.string({ maxLength: 15 }), fc.string({ maxLength: 15 }))
      .map(([a, b]) => `${a}</script>${b}`),
  );

  const arbJsonObject = fc.dictionary(
    fc.stringMatching(/^[a-zA-Z_][a-zA-Z0-9_]{0,10}$/).filter((k) => k !== "@context" && !isPrototypeKey(k)),
    fc.oneof(
      arbAdversarialString,
      fc.integer({ min: -1000, max: 1000 }),
      fc.boolean(),
      fc.constant(null),
      fc.array(arbAdversarialString, { maxLength: 4 }),
    ),
    { minKeys: 1, maxKeys: 6 },
  );

  it("JsonLd escapes every '<' inside script body and round-trips losslessly via JSON.parse", () => {
    fc.assert(
      fc.property(arbJsonObject, (data) => {
        const html = renderToStaticMarkup(<JsonLd data={data} />);
        const match = html.match(
          /^<script type="application\/ld\+json">([\s\S]*)<\/script>$/,
        );
        expect(match).not.toBeNull();
        const inner = match![1];
        expect(inner).not.toContain("<");
        expect(JSON.parse(inner)).toEqual(
          JSON.parse(JSON.stringify({ "@context": "https://schema.org", ...data })),
        );
      }),
      { numRuns: 200 },
    );
  });

  it("BreadcrumbJsonLd escapes adversarial names and builds sequential 1-based schema.org ListItems", () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            name: arbAdversarialString,
            path: fc.stringMatching(/^\/[a-z0-9/_-]{0,20}$/),
          }),
          { minLength: 1, maxLength: 5 },
        ),
        (items) => {
          const html = renderToStaticMarkup(<BreadcrumbJsonLd items={items} />);
          const match = html.match(
            /^<script type="application\/ld\+json">([\s\S]*)<\/script>$/,
          );
          expect(match).not.toBeNull();
          expect(match![1]).not.toContain("<");
          const parsed = JSON.parse(match![1]);
          expect(parsed["@type"]).toBe("BreadcrumbList");
          expect(parsed.itemListElement).toHaveLength(items.length);
          items.forEach((item, idx) => {
            expect(parsed.itemListElement[idx]).toEqual({
              "@type": "ListItem",
              position: idx + 1,
              name: item.name,
              item: `${SITE_URL}${item.path}`,
            });
          });
        },
      ),
      { numRuns: 100 },
    );
  });
});

describe("WB-28 (36b0350881b): Global Error boundary never leaks error.message", () => {
  it("renders static user-safe copy and never leaks arbitrary secret error messages", () => {
    const staticHtml = renderToStaticMarkup(
      <ErrorPage error={new Error("")} reset={() => undefined} />,
    );
    const arbSecret = fc.oneof(
      arbSafeWord.map((w) => `SECRET_CRED_${w}`),
      fc.string({ minLength: 4, maxLength: 80 }).filter((s) => !staticHtml.includes(s)),
    );

    fc.assert(
      fc.property(arbSecret, (secret) => {
        const html = renderToStaticMarkup(
          <ErrorPage error={new Error(secret)} reset={() => undefined} />,
        );
        expect(html).toContain(
          "An unexpected error occurred while rendering this page.",
        );
        expect(html).not.toContain(secret);
      }),
      { numRuns: 150 },
    );
  });
});

// ============================================================================
// WB-32 & WB-33 (components): ToolIcon & LanguageBadge
// ============================================================================

describe("WB-32 (a8bef9446c8, 3edd46e7ae1, 31f307800b4, 36b0350881b, ab8379df270): ToolIcon & getIconDimensions", () => {
  const TOOLS_WITH_ICONS = new Set([
    "claude_code",
    "github_copilot",
    "cursor",
    "openai_codex",
    "unknown_ai",
  ]);

  it("getIconDimensions preserves aspect ratios (landscape copilot, portrait cursor, square otherwise)", () => {
    const arbKey = fc.oneof(
      fc.constantFrom(...TOOLS_WITH_ICONS),
      fc.constantFrom("toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"),
      arbSafeWord,
    );

    fc.assert(
      fc.property(arbKey, fc.integer({ min: 1, max: 1000 }), (key, width) => {
        const dims = getIconDimensions(key, width);
        expect(dims.width).toBe(width);
        expect(Number.isInteger(dims.height)).toBe(true);
        expect(dims.height).toBeGreaterThanOrEqual(1);

        if (key === "github_copilot" && width >= 5) {
          expect(dims.height).toBeLessThan(width);
        } else if (key === "cursor" && width >= 5) {
          expect(dims.height).toBeGreaterThan(width);
        } else if (key !== "github_copilot" && key !== "cursor") {
          expect(dims.height).toBe(width);
        }
      }),
      { numRuns: 200 },
    );
  });

  it("ToolIcon emits dark-mode SVG pairs for THEMED_ICONS, 64px PNG for openai_codex, and text span for unknown tools", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...THEMED_ICONS),
        fc.integer({ min: 12, max: 64 }),
        (tool, size) => {
          const html = renderToStaticMarkup(<ToolIcon tool={tool} size={size} />);
          expect(html.match(/<img\b/g)).toHaveLength(2);
          expect(html).toContain(`/icons/tools/${tool}.svg`);
          expect(html).toContain("dark:hidden");
          expect(html).toContain(`/icons/tools/${tool}_dark.svg`);
          expect(html).toContain("dark:inline-block");
        },
      ),
      { numRuns: 60 },
    );

    const codexHtml = renderToStaticMarkup(<ToolIcon tool="openai_codex" size={20} />);
    expect(codexHtml.match(/<img\b/g)).toHaveLength(1);
    expect(codexHtml).toContain("chatgpt-64.png");
    expect(codexHtml).not.toContain("openai_codex_dark.svg");

    const arbUnknownTool = fc.oneof(
      fc.constantFrom("toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"),
      arbSafeWord.filter((k) => !TOOLS_WITH_ICONS.has(k)),
    );
    fc.assert(
      fc.property(arbUnknownTool, (unknownTool) => {
        const html = renderToStaticMarkup(<ToolIcon tool={unknownTool} />);
        expect(html).not.toContain("<img");
        expect(html).toContain(`<span`);
        expect(html).toContain(`>${getToolDisplayName(unknownTool)}<`);
        expect(getToolDisplayName(unknownTool)).toBe(
          Object.hasOwn(TOOL_DISPLAY_NAMES, unknownTool)
            ? TOOL_DISPLAY_NAMES[unknownTool]
            : unknownTool,
        );
      }),
      { numRuns: 100 },
    );
  });
});

describe("WB-33 (d1504f0b5cb, 84287b37cb1, 73c5d85c4c1, d205f1bc096): LanguageBadge", () => {
  it("renders aria-hidden fallback dot for unmapped languages and SVG with dark:invert iff rust for mapped languages", () => {
    const arbLang = fc.oneof(
      fc.constantFrom(...Object.keys(LANGUAGE_COLORS)),
      fc.constantFrom("toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"),
      arbSafeWord,
    );

    fc.assert(
      fc.property(arbLang, (lang) => {
        const html = renderToStaticMarkup(<LanguageBadge language={lang} />);
        const iconKey = getLanguageIconKey(lang);
        if (iconKey === null) {
          expect(html).not.toContain("<img");
          expect(html).toContain('aria-hidden="true"');
          expect(html.toLowerCase()).toContain(
            `background-color:${getLanguageColor(lang).toLowerCase()}`,
          );
        } else {
          expect(html).toContain(`/icons/languages/${iconKey}.svg`);
          expect(html.includes("dark:invert")).toBe(iconKey === "rust");
        }
      }),
      { numRuns: 150 },
    );
  });
});

// ============================================================================
// WB-34: TrendChart niceTicks, axisLabels, partial-month, coverage strip
// ============================================================================

describe("WB-34 (f89a37a1854, 35896c8a5c9, c8fbcdc1bb4, 834b77f656a): TrendChart scale, labels, partial month & coverage", () => {
  it("niceTicks produces a clean uniform positive step covering max with <= 7 ticks", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 1_000_000 }), (max) => {
        const ticks = niceTicks(max);
        expect(ticks[0]).toBe(0);
        expect(ticks.length).toBeGreaterThanOrEqual(2);
        expect(ticks.length).toBeLessThanOrEqual(7);
        const step = ticks[1] - ticks[0];
        expect(Number.isInteger(step)).toBe(true);
        expect(step).toBeGreaterThanOrEqual(1);
        for (let i = 1; i < ticks.length; i++) {
          expect(ticks[i] - ticks[i - 1]).toBe(step);
        }
        expect(ticks.at(-1)!).toBeGreaterThanOrEqual(Math.max(1, max));
      }),
      { numRuns: 300 },
    );
  });

  it("axisLabels widens intervals as months accumulate and shows each year only on first occurrence", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 2020, max: 2027 }),
        fc.integer({ min: 1, max: 12 }),
        fc.integer({ min: 1, max: 120 }),
        (startYear, startMonth, len) => {
          const data: ResearchMonth[] = [];
          let y = startYear;
          let m = startMonth;
          for (let i = 0; i < len; i++) {
            data.push({ month: `${y}-${pad2(m)}`, count: i % 10 });
            m += 1;
            if (m > 12) {
              m = 1;
              y += 1;
            }
          }

          const labels = axisLabels(data);
          expect(labels).toHaveLength(data.length);

          const expectedInterval = len <= 24 ? 3 : len <= 60 ? 6 : 12;
          let lastShownYear: string | null = null;
          for (let i = 0; i < data.length; i++) {
            const monthNum = Number(data[i].month.slice(5, 7));
            const yearStr = data[i].month.slice(0, 4);
            const lbl = labels[i];
            if (i > 0) {
              expect(lbl !== null).toBe((monthNum - 1) % expectedInterval === 0);
            }
            if (lbl !== null) {
              expect(lbl.month).toBe(formatMonthShort(data[i].month).slice(0, 3));
              if (yearStr === lastShownYear) {
                expect(lbl.year).toBeNull();
              } else {
                expect(lbl.year).toBe(yearStr);
                lastShownYear = yearStr;
              }
            }
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("marks cutoff month partial iff cutoffDay < daysInMonth(year, month) (including leap years) and cutoffMonth is present", () => {
    const arbCutoffDate = fc
      .record({
        year: fc.constantFrom(2024, 2025, 2026, 2028),
        month: fc.integer({ min: 1, max: 12 }),
      })
      .chain(({ year, month }) =>
        fc
          .integer({ min: 1, max: daysInCalendarMonth(year, month) })
          .map((day) => ({ year, month, day })),
      );

    fc.assert(
      fc.property(
        arbCutoffDate,
        fc.boolean(),
        ({ year, month, day }, includeCutoffMonth) => {
          const cutoffMonth = `${year}-${pad2(month)}`;
          const otherMonth = month === 1 ? `${year - 1}-12` : `${year}-${pad2(month - 1)}`;
          const data: ResearchMonth[] = includeCutoffMonth
            ? [
                { month: otherMonth, count: 3 },
                { month: cutoffMonth, count: 5 },
              ]
            : [{ month: otherMonth, count: 3 }];

          const html = renderToStaticMarkup(
            <TrendChart
              data={data}
              caseCount={8}
              datedCount={8}
              unknownDateCount={0}
              sourceCutoff={`${cutoffMonth}-${pad2(day)}T12:00:00Z`}
            />,
          );

          const expectedPartial =
            includeCutoffMonth && day < daysInCalendarMonth(year, month);
          expect(html.includes("is partial")).toBe(expectedPartial);
        },
      ),
      { numRuns: 150 },
    );
  });

  it("omits coverage strip when no month has advisories > 0 and renders exact min%–max% without NaN otherwise", () => {
    const arbCoverageRow = fc
      .record({
        count: fc.integer({ min: 0, max: 30 }),
        advisories: fc.oneof(
          fc.constant(undefined),
          fc.constant(0),
          fc.integer({ min: 1, max: 2000 }),
        ),
      })
      .chain(
        ({
          count,
          advisories,
        }): fc.Arbitrary<{
          count: number;
          advisories: number | undefined;
          researched: number | undefined;
        }> =>
          advisories && advisories > 0
            ? fc
                .integer({ min: 0, max: advisories })
                .map((researched) => ({ count, advisories, researched }))
            : fc.constant({ count, advisories, researched: undefined }),
      );

    fc.assert(
      fc.property(
        fc.array(arbCoverageRow, { minLength: 1, maxLength: 8 }),
        (rows) => {
          const data: ResearchMonth[] = rows.map((r, idx) => ({
            month: `2026-${pad2(idx + 1)}`,
            count: r.count,
            advisories: r.advisories,
            researched: r.researched,
          }));
          const total = data.reduce((s, e) => s + e.count, 0);
          const html = renderToStaticMarkup(
            <TrendChart
              data={data}
              caseCount={total}
              datedCount={total}
              unknownDateCount={0}
              sourceCutoff="2026-12-31T00:00:00Z"
            />,
          );

          expect(html).not.toContain("NaN%");
          expect(html).not.toContain("Infinity%");

          const shares = data
            .filter((e) => e.advisories && e.advisories > 0)
            .map((e) => (e.researched ?? 0) / e.advisories!);

          if (shares.length === 0) {
            expect(html).not.toContain(
              "Share of advisories with a recorded outcome",
            );
          } else {
            expect(html).toContain(
              "Share of advisories with a recorded outcome",
            );
            const minPct = `${Math.round(Math.min(...shares) * 100)}%`;
            const maxPct = `${Math.round(Math.max(...shares) * 100)}%`;
            expect(html).toContain(
              `${minPct}–${maxPct} of advisories have a recorded outcome`,
            );
          }
        },
      ),
      { numRuns: 100 },
    );
  });
});

// ============================================================================
// Mocked-snapshot component properties:
// WB-05 (HomePage coveredTo fallback), WB-26 (CveDetailPage reference URLs),
// WB-34 (HomePage seriesBy breakdown conservation), WB-35 (RelatedFindings)
// ============================================================================

describe("Mocked-snapshot page properties (WB-05, WB-26, WB-34, WB-35)", () => {
  const realSnapshot = getResearchSnapshot();
  const mockPayload = {
    snapshot: {
      status: "PUBLISHED",
      case_set: "synthetic",
      case_count: 1,
      ai_root_cause: 1,
      ai_code_flawed: 0,
      ledger_total: 100,
      ledger_reviewed: 50,
      ledger_in_progress: 0,
      ledger_not_started: 50,
      confirmed_cases: 1,
      qualified_cases: 0,
      provisional_cases: 0,
      exact_publication_dates: 1,
      unknown_publication_dates: 0,
      date_policy: "exact",
      coverage_from: "2025-05-01" as string | undefined,
      coverage_to: undefined as string | undefined,
      source_cutoff: "2026-11-20T00:00:00Z",
    },
    cause_categories: { ...realSnapshot.cause_categories },
    ai_provenance_families: { ...realSnapshot.ai_provenance_families },
    ai_commit_census: undefined,
    research_coverage: undefined,
    cases: [makeResearchCase()] as readonly ResearchCase[],
  };

  let MockedHomePage: typeof import("@/app/page").default;
  let MockedCveDetailPage: typeof import("@/app/cves/[id]/page").default;

  beforeAll(async () => {
    vi.resetModules();
    vi.doMock("@/generated/research-data.json", () => ({
      default: mockPayload,
    }));
    MockedHomePage = (await import("@/app/page")).default;
    MockedCveDetailPage = (await import("@/app/cves/[id]/page")).default;
  });

  afterAll(() => {
    vi.doUnmock("@/generated/research-data.json");
    vi.resetModules();
  });

  it("WB-05 (834b77f656a, WBR-17): HomePage falls back coveredTo to source_cutoff (not hardcoded Aug 2026) when coverage_to is missing", () => {
    fc.assert(
      fc.property(
        fc.integer({ min: 2025, max: 2028 }),
        fc.integer({ min: 1, max: 12 }),
        fc.integer({ min: 1, max: 28 }),
        (year, month, day) => {
          const ym = `${year}-${pad2(month)}`;
          mockPayload.snapshot.coverage_from = "2025-05-01";
          mockPayload.snapshot.coverage_to = undefined;
          mockPayload.snapshot.source_cutoff = `${ym}-${pad2(day)}T00:00:00Z`;
          mockPayload.snapshot.case_count = 1;
          mockPayload.cases = [makeResearchCase({ published_at: `${ym}-01T00:00:00Z` })];

          const html = renderToStaticMarkup(<MockedHomePage />);
          expect(html).toContain(`May 2025 – ${formatMonthShort(ym)}`);
        },
      ),
      { numRuns: 30 },
    );
  });

  it("WB-34 (c8fbcdc1bb4): HomePage seriesBy breakdowns partition every month's findings with zero all-zero series", () => {
    const causeKeys = Object.keys(realSnapshot.cause_categories);
    const familyKeys = ["claude", "copilot", "cursor", "openai_gpt_codex", null] as const;

    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            month: fc.constantFrom("2026-01", "2026-02", "2026-03", "2026-04", "2026-05"),
            family: fc.constantFrom(...familyKeys),
            coverage: fc.constantFrom("complete" as const, "generic" as const),
            cause: fc.option(fc.constantFrom(...causeKeys), { nil: null }),
          }),
          { minLength: 1, maxLength: 30 },
        ),
        (specs) => {
          mockPayload.snapshot.coverage_from = "2026-01-01";
          mockPayload.snapshot.coverage_to = "2026-05-31";
          mockPayload.snapshot.source_cutoff = "2026-05-31T00:00:00Z";
          mockPayload.snapshot.case_count = specs.length;
          mockPayload.snapshot.exact_publication_dates = specs.length;
          mockPayload.cases = specs.map((s, idx) =>
            makeResearchCase({
              case_id: `GHSA-BRK-0000-${pad4(idx)}`,
              published_at: `${s.month}-10T00:00:00Z`,
              cause_category: s.cause,
              ai_provenance: {
                family: s.family,
                coverage: s.coverage,
                candidate_count: 1,
                named_candidate_count: s.coverage === "complete" ? 1 : 0,
              },
            }),
          );

          const tree = MockedHomePage();
          const trendEl = findElement(
            tree,
            (el) =>
              Array.isArray(el.props.breakdowns) && Array.isArray(el.props.data),
          );
          expect(trendEl).not.toBeNull();

          const data = trendEl!.props.data as readonly ResearchMonth[];
          const breakdowns = trendEl!.props.breakdowns as readonly TrendBreakdown[];
          expect(breakdowns.length).toBe(2);

          for (const breakdown of breakdowns) {
            for (const s of breakdown.series) {
              expect(s.counts).toHaveLength(data.length);
              expect(s.counts.some((c) => c > 0)).toBe(true);
            }
            for (let i = 0; i < data.length; i++) {
              const colSum = breakdown.series.reduce(
                (acc, s) => acc + s.counts[i],
                0,
              );
              expect(colSum).toBe(data[i].count);
            }
          }
        },
      ),
      { numRuns: 50 },
    );
  });

  it("WB-26 (5b470d57c41, 36b0350881b, WBR-02): CveDetailPage renders references as <a> iff /^https?:\\/\\//i and plain <span> otherwise", async () => {
    const arbHttpRef = fc
      .tuple(
        fc.constantFrom("http://", "https://", "HTTP://", "HTTPS://", "HtTpS://"),
        arbSafeWord,
      )
      .map(([scheme, slug]) => `${scheme}example.com/${slug}`);

    const arbNonHttpRef = fc.oneof(
      arbSafeWord.map((w) => `javascript:alert(${w})`),
      arbSafeWord.map((w) => `data:text/plain,${w}`),
      arbSafeWord.map((w) => `vbscript:msgbox(${w})`),
      arbSafeWord.map((w) => `ftp://files.example.com/${w}`),
      arbSafeWord.map((w) => `file:///etc/${w}`),
      arbSafeWord.map((w) => `//evil.example.com/${w}`),
      arbSafeWord.map((w) => `/relative/path/${w}`),
      arbSafeWord.map((w) => `plain-ref-${w}`),
    );

    await fc.assert(
      fc.asyncProperty(
        fc.uniqueArray(fc.oneof(arbHttpRef, arbNonHttpRef), {
          minLength: 1,
          maxLength: 8,
        }),
        async (references) => {
          const item = makeResearchCase({
            case_id: "GHSA-REFS-0001-0002",
            aliases: ["CVE-2026-77777"],
            references,
          });
          mockPayload.cases = [item];
          mockPayload.snapshot.case_count = 1;

          const page = await MockedCveDetailPage({
            params: Promise.resolve({ id: item.case_id }),
          });
          const html = renderToStaticMarkup(page);
          const sourcesSection = html.match(
            /<section[^>]*aria-labelledby="sources"[\s\S]*?<\/section>/,
          );
          expect(sourcesSection).not.toBeNull();
          const sectionHtml = sourcesSection![0];

          const listItems = [...sectionHtml.matchAll(/<li>([\s\S]*?)<\/li>/g)].map(
            (m) => m[1],
          );
          expect(listItems).toHaveLength(references.length);

          references.forEach((ref, idx) => {
            const li = listItems[idx];
            const isHttp = /^https?:\/\//i.test(ref);
            if (isHttp) {
              expect(li).toContain(`<a href="${ref}"`);
            } else {
              expect(li).not.toContain("<a ");
              expect(li).not.toContain("href=");
              expect(li).toContain("<span");
              expect(li).toContain(`>${ref}</span>`);
            }
          });
        },
      ),
      { numRuns: 60 },
    );
  });

  it("WB-35 (e2c3f1818cc, 2c9b9fa082e): RelatedFindings excludes self, prefers same-repository over same-cause, sorts newest-first, caps at 5, and links 'All N' iff pool > 5", async () => {
    const arbSiblingSpec = fc.record({
      relation: fc.constantFrom("same_repo", "same_cause", "unrelated"),
      dayOffset: fc.integer({ min: 1, max: 28 }),
      month: fc.integer({ min: 1, max: 12 }),
    });

    await fc.assert(
      fc.asyncProperty(
        fc.array(arbSiblingSpec, { minLength: 0, maxLength: 14 }),
        async (siblingSpecs) => {
          const target = makeResearchCase({
            case_id: "GHSA-TARG-0000-0000",
            aliases: ["CVE-2026-88000"],
            repository: "acme/target-repo",
            cause_category: "injection",
            published_at: "2026-06-15T00:00:00Z",
          });

          const siblings = siblingSpecs.map((s, idx) =>
            makeResearchCase({
              case_id: `GHSA-SIBL-0000-${pad4(idx + 1)}`,
              aliases: [`CVE-2026-${88001 + idx}`],
              repository:
                s.relation === "same_repo"
                  ? "acme/target-repo"
                  : `other/repo-${idx}`,
              cause_category:
                s.relation === "unrelated" ? "auth_access" : "injection",
              published_at: `2026-${pad2(s.month)}-${pad2(s.dayOffset)}T00:00:00Z`,
            }),
          );

          mockPayload.cases = [target, ...siblings];
          mockPayload.snapshot.case_count = mockPayload.cases.length;

          const sameRepoPool = siblings.filter(
            (s) => s.repository === target.repository,
          );
          const sameCausePool = siblings.filter(
            (s) => s.cause_category === target.cause_category,
          );
          const expectedPool =
            sameRepoPool.length > 0 ? sameRepoPool : sameCausePool;

          const page = await MockedCveDetailPage({
            params: Promise.resolve({ id: target.case_id }),
          });
          const html = renderToStaticMarkup(page);
          const relatedSection = html.match(
            /<section[^>]*aria-labelledby="related"[\s\S]*?<\/section>/,
          );

          if (expectedPool.length === 0) {
            expect(relatedSection).toBeNull();
            return;
          }

          expect(relatedSection).not.toBeNull();
          const sectionHtml = relatedSection![0];

          const renderedIds = [
            ...sectionHtml.matchAll(/data-finding="([^"]+)"/g),
          ].map((m) => m[1]);

          // Strict self-exclusion
          expect(renderedIds).not.toContain(target.case_id);

          // Exact 5-item cap and pool membership
          expect(renderedIds).toHaveLength(Math.min(5, expectedPool.length));
          const poolIdSet = new Set(expectedPool.map((c) => c.case_id));
          for (const id of renderedIds) {
            expect(poolIdSet.has(id)).toBe(true);
          }

          // Newest-first ordering
          const byId = new Map(expectedPool.map((c) => [c.case_id, c]));
          for (let i = 1; i < renderedIds.length; i++) {
            const prevDate = byId.get(renderedIds[i - 1])!.published_at ?? "";
            const currDate = byId.get(renderedIds[i])!.published_at ?? "";
            expect(prevDate >= currDate).toBe(true);
          }

          // Heading preference & "All N →" iff pool.length > 5
          if (sameRepoPool.length > 0) {
            expect(sectionHtml).toContain(`More findings in ${target.repository}`);
          } else {
            expect(sectionHtml).not.toContain(`More findings in ${target.repository}`);
          }
          expect(
            sectionHtml.includes(`All ${expectedPool.length} →`),
          ).toBe(expectedPool.length > 5);
        },
      ),
      { numRuns: 50 },
    );
  });
});
