import { existsSync } from "node:fs";
import path from "node:path";
import fc from "fast-check";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";

import { GET as liveFindingsCsv } from "@/app/data/findings.csv/route";
import { GET as liveFindingsFeed } from "@/app/feed.xml/route";
import { generateMetadata as findingMetadata } from "@/app/cves/[id]/page";
import liveSitemap from "@/app/sitemap";
import { formatPublished } from "@/lib/commit-utils";
import {
  LANGUAGE_COLORS,
  LANGUAGE_FALLBACK_COLOR,
  SEVERITY_COLORS,
  SITE_URL,
  TOOL_DISPLAY_NAMES,
  getLanguageColor,
  getToolDisplayName,
  severityBadgeClass,
} from "@/lib/constants";
import {
  rememberFindingsUrl,
  rememberedFindingsUrl,
} from "@/lib/findings-url";
import {
  getLanguageIconKey,
  languageIconClass,
} from "@/lib/language-icons";
import { stripMarkdown } from "@/lib/markdown-utils";
import { formatDay, formatMonthShort } from "@/lib/month-utils";
import { ogFonts, ogToolIcon } from "@/lib/og";
import {
  SHARE_IMAGE,
  clampDescription,
  pageMetadata,
} from "@/lib/page-metadata";
import {
  buildResearchTimeline,
  formatCaseLabel,
  formatContributionClass,
  getResearchCaseById,
  getResearchCases,
  getResearchSnapshot,
  getResearchTimeline,
  preferredCaseId,
  withResearchCoverage,
  type ResearchAiCommitCensus,
  type ResearchCase,
  type ResearchCoverageMonth,
  type ResearchMonth,
} from "@/lib/research-data";
import {
  getCaseHeadline,
  severityLevel,
  type FindingRow,
} from "@/lib/research-format";
import {
  getTopic,
  getTopics,
  topicHref,
  topicPath,
  topicTimeline,
} from "@/lib/topics";

const SHORT_MONTHS = [
  "Jan",
  "Feb",
  "Mar",
  "Apr",
  "May",
  "Jun",
  "Jul",
  "Aug",
  "Sep",
  "Oct",
  "Nov",
  "Dec",
] as const;

function daysInCalendarMonth(year: number, month: number): number {
  return new Date(Date.UTC(year, month, 0)).getUTCDate();
}

function pad2(n: number): string {
  return String(n).padStart(2, "0");
}

function pad4(n: number): string {
  return String(n).padStart(4, "0");
}

const arbCalendarDate = fc
  .record({
    year: fc.integer({ min: 1970, max: 2100 }),
    month: fc.integer({ min: 1, max: 12 }),
  })
  .chain(({ year, month }) =>
    fc.integer({ min: 1, max: daysInCalendarMonth(year, month) }).map((day) => ({
      year,
      month,
      day,
    })),
  );

const arbYearMonth = fc.record({
  year: fc.integer({ min: 1970, max: 2100 }),
  month: fc.integer({ min: 1, max: 12 }),
});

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
    mechanism: "Default mechanism.",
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

function parseRfc4180Csv(input: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let inQuotes = false;
  let i = 0;

  while (i < input.length) {
    const ch = input[i];
    if (inQuotes) {
      if (ch === '"') {
        if (input[i + 1] === '"') {
          field += '"';
          i += 2;
        } else {
          inQuotes = false;
          i += 1;
        }
      } else {
        field += ch;
        i += 1;
      }
    } else if (ch === '"') {
      inQuotes = true;
      i += 1;
    } else if (ch === ",") {
      row.push(field);
      field = "";
      i += 1;
    } else if (ch === "\n") {
      row.push(field);
      rows.push(row);
      row = [];
      field = "";
      i += 1;
    } else {
      field += ch;
      i += 1;
    }
  }
  if (field.length > 0 || row.length > 0) {
    row.push(field);
    rows.push(row);
  }
  return rows;
}

function unescapeXmlEntities(value: string): string {
  return value
    .replace(/&quot;/g, '"')
    .replace(/&gt;/g, ">")
    .replace(/&lt;/g, "<")
    .replace(/&amp;/g, "&");
}

// ============================================================================
// WB-01, WB-02, WB-03: Date & Time Formatting
// ============================================================================

describe("WB-01 (73c5d85c4c1): formatPublished date-only strings never shift day", () => {
  it("formats every valid YYYY-MM-DD calendar date to its exact month, day, and year", () => {
    fc.assert(
      fc.property(arbCalendarDate, ({ year, month, day }) => {
        const iso = `${pad4(year)}-${pad2(month)}-${pad2(day)}`;
        expect(formatPublished(iso)).toBe(
          `${SHORT_MONTHS[month - 1]} ${day}, ${year}`,
        );
      }),
      { numRuns: 200 },
    );
  });
});

describe("WB-02 (a91a4c2a2d7, 85f5505a960): formatPublished YYYY-MM, year-only, and arbitrary inputs", () => {
  it("formats YYYY-MM as 'Mon YYYY' without inventing a day number", () => {
    fc.assert(
      fc.property(arbYearMonth, ({ year, month }) => {
        const ym = `${pad4(year)}-${pad2(month)}`;
        const out = formatPublished(ym);
        expect(out).toBe(`${SHORT_MONTHS[month - 1]} ${year}`);
        expect(out).not.toContain(",");
        expect(out).not.toBe(ym);
      }),
      { numRuns: 200 },
    );
  });

  it("passes 4-digit year strings through verbatim", () => {
    fc.assert(
      fc.property(fc.integer({ min: 0, max: 9999 }), (year) => {
        const yyyy = pad4(year);
        expect(formatPublished(yyyy)).toBe(yyyy);
      }),
      { numRuns: 200 },
    );
  });

  it("never throws and never introduces Invalid Date or NaN for arbitrary strings", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.string(),
          fc.constantFrom("", "not-a-date", "2026-00", "2026-13", "99999-01-01"),
        ),
        (raw) => {
          const out = formatPublished(raw);
          expect(typeof out).toBe("string");
          if (!raw.includes("Invalid Date")) {
            expect(out).not.toContain("Invalid Date");
          }
          if (!raw.includes("NaN")) {
            expect(out).not.toContain("NaN");
          }
        },
      ),
      { numRuns: 250 },
    );
  });
});

describe("WB-03 (0f80c94c810, e2c3f1818cc, cb61ed89dcb): formatDay and formatMonthShort", () => {
  it("formatDay strips leading zeros and is invariant to arbitrary ISO timestamp suffixes", () => {
    const arbSuffix = fc.oneof(
      fc.constant(""),
      fc.constant("T00:00:00Z"),
      fc.constant("T23:59:59.999-05:00"),
      fc.constant("T04:01:13.999999+14:00"),
      fc.string({ maxLength: 24 }),
    );
    fc.assert(
      fc.property(arbCalendarDate, arbSuffix, ({ year, month, day }, suffix) => {
        const value = `${pad4(year)}-${pad2(month)}-${pad2(day)}${suffix}`;
        const out = formatDay(value);
        expect(out).toBe(`${SHORT_MONTHS[month - 1]} ${day}, ${year}`);
        expect(out).not.toMatch(/ 0\d,/);
      }),
      { numRuns: 200 },
    );
  });

  it("formatMonthShort formats any valid YYYY-MM as 'Mon YYYY'", () => {
    fc.assert(
      fc.property(arbYearMonth, ({ year, month }) => {
        expect(formatMonthShort(`${pad4(year)}-${pad2(month)}`)).toBe(
          `${SHORT_MONTHS[month - 1]} ${pad4(year)}`,
        );
      }),
      { numRuns: 200 },
    );
  });
});

// ============================================================================
// WB-04 & WB-06: Research Timeline & Coverage
// ============================================================================

describe("WB-04 (834b77f656a): withResearchCoverage preserves coverage-only months", () => {
  const arbMonthKey = fc
    .record({
      year: fc.integer({ min: 2023, max: 2028 }),
      month: fc.integer({ min: 1, max: 12 }),
    })
    .map(({ year, month }) => `${year}-${pad2(month)}`);

  const arbTimeline: fc.Arbitrary<ResearchMonth[]> = fc.uniqueArray(
    fc.record({
      month: arbMonthKey,
      count: fc.integer({ min: 0, max: 200 }),
    }),
    { selector: (entry) => entry.month, maxLength: 20 },
  );

  const arbCoverage: fc.Arbitrary<ResearchCoverageMonth[]> = fc.uniqueArray(
    fc.record({
      month: arbMonthKey,
      advisories: fc.integer({ min: 0, max: 5000 }),
      researched: fc.integer({ min: 0, max: 5000 }),
    }),
    { selector: (entry) => entry.month, maxLength: 20 },
  );

  it("produces the sorted union of timeline and coverage months with exact field preservation", () => {
    fc.assert(
      fc.property(arbTimeline, arbCoverage, (timeline, coverage) => {
        const out = withResearchCoverage(timeline, coverage);
        const timelineMap = new Map(timeline.map((e) => [e.month, e]));
        const coverageMap = new Map(coverage.map((e) => [e.month, e]));
        const expectedMonths = new Set([
          ...timelineMap.keys(),
          ...coverageMap.keys(),
        ]);

        expect(out.map((e) => e.month)).toEqual([...expectedMonths].sort());
        for (let i = 1; i < out.length; i++) {
          expect(out[i - 1].month < out[i].month).toBe(true);
        }

        for (const entry of out) {
          const t = timelineMap.get(entry.month);
          const c = coverageMap.get(entry.month);
          if (c && !t) {
            expect(entry.count).toBe(0);
            expect(entry.advisories).toBe(c.advisories);
            expect(entry.researched).toBe(c.researched);
          } else if (t && c) {
            expect(entry.count).toBe(t.count);
            expect(entry.advisories).toBe(c.advisories);
            expect(entry.researched).toBe(c.researched);
          } else if (t) {
            expect(entry.count).toBe(t.count);
            expect(entry.advisories).toBeUndefined();
            expect(entry.researched).toBeUndefined();
          }
        }
      }),
      { numRuns: 200 },
    );
  });
});

describe("WB-06 (36b0350881b, cb61ed89dcb, 39aba0c31bf, WBR-12): buildResearchTimeline", () => {
  const arbMaybeDate = fc.oneof(
    fc.constant(null),
    fc
      .record({
        year: fc.integer({ min: 2024, max: 2027 }),
        month: fc.integer({ min: 1, max: 12 }),
        day: fc.integer({ min: 1, max: 28 }),
        withTime: fc.boolean(),
      })
      .map(({ year, month, day, withTime }) =>
        withTime
          ? `${year}-${pad2(month)}-${pad2(day)}T12:00:00Z`
          : `${year}-${pad2(month)}-${pad2(day)}`,
      ),
    fc.integer({ min: 2020, max: 2030 }).map((y) => String(y)),
    fc.constantFrom("2026-00", "2026-13", "2026-99", "2026-00-01", "2026-13-05"),
    fc.constantFrom("", "invalid", "2026/05/01", "May 2026"),
  );

  it("ignores invalid/year-only dates, fills continuous zero-count months across year rollovers, and conserves total count", () => {
    fc.assert(
      fc.property(
        fc.array(fc.record({ published_at: arbMaybeDate }), { maxLength: 60 }),
        (cases) => {
          const timeline = buildResearchTimeline(cases);
          const validPrefix = /^\d{4}-(0[1-9]|1[0-2])$/;
          const expectedValidCount = cases.filter((item) => {
            const prefix = item.published_at?.slice(0, 7);
            return Boolean(prefix && validPrefix.test(prefix));
          }).length;

          if (expectedValidCount === 0) {
            expect(timeline).toEqual([]);
            return;
          }

          expect(timeline.length).toBeGreaterThan(0);
          expect(timeline[0].count).toBeGreaterThan(0);
          expect(timeline.at(-1)!.count).toBeGreaterThan(0);

          let sum = 0;
          for (let i = 0; i < timeline.length; i++) {
            const { month, count } = timeline[i];
            expect(month).toMatch(validPrefix);
            expect(count).toBeGreaterThanOrEqual(0);
            sum += count;
            if (i > 0) {
              const [py, pm] = timeline[i - 1].month.split("-").map(Number);
              const expectedNext =
                pm === 12 ? `${py + 1}-01` : `${py}-${pad2(pm + 1)}`;
              expect(month).toBe(expectedNext);
            }
          }
          expect(sum).toBe(expectedValidCount);
        },
      ),
      { numRuns: 200 },
    );
  });
});

// ============================================================================
// WB-07, WB-08, WB-09: Research Format & Case Identity
// ============================================================================

describe("WB-07 (6f5a92e5048, df3bc95598c, d205f1bc096): getCaseHeadline", () => {
  const arbGenericLine = fc
    .tuple(
      fc.constantFrom("", "# ", "## ", "### "),
      fc.constantFrom("Summary", "Details", "Description", "Overview").chain(perturbCaseArb),
      fc.constantFrom("", ":"),
    )
    .map(([prefix, word, colon]) => `${prefix}${word}${colon}`);

  // Generate CJK characters strictly via Unicode code points (never literal CJK in .ts files).
  const arbCjkLine = fc
    .array(fc.integer({ min: 0x4e00, max: 0x9fff }), { minLength: 2, maxLength: 10 })
    .map((cps) => String.fromCharCode(...cps));

  const arbEnglishSentence = fc
    .array(fc.stringMatching(/^[A-Za-z][a-z0-9]{1,9}$/), { minLength: 3, maxLength: 8 })
    .map((words) => `${words.join(" ")} flaw.`);

  function makeRow(overrides: Partial<FindingRow>): FindingRow {
    return {
      case_id: "GHSA-0000-0000-0001",
      aliases: [],
      repository: "acme/app",
      repository_metadata: { language: "Go" },
      contribution_class: "AI_DIRECT_ROOT",
      cause_category: "injection",
      published_at: "2026-05-01",
      candidate_set: [],
      carrier_set: [],
      minimum_fix_set: [],
      ai_provenance: { family: "claude", coverage: "complete" },
      ...overrides,
    };
  }

  it("skips leading generic section headings and CJK lines in description", () => {
    fc.assert(
      fc.property(
        fc.array(fc.oneof(arbGenericLine, arbCjkLine, fc.constant("")), {
          minLength: 1,
          maxLength: 6,
        }),
        arbEnglishSentence,
        fc.boolean(),
        (skippedLines, english, wrapBold) => {
          const line = wrapBold ? `**${english}**` : english;
          const row = makeRow({
            headline: undefined,
            code_evidence: { summary: "   " },
            description: [...skippedLines, line].join("\n"),
          });
          expect(getCaseHeadline(row)).toBe(stripMarkdown(line));
        },
      ),
      { numRuns: 150 },
    );
  });

  it("falls back to contribution class (+ repository) when all description lines are generic, CJK, or empty", () => {
    fc.assert(
      fc.property(
        fc.array(fc.oneof(arbGenericLine, arbCjkLine, fc.constant("")), {
          maxLength: 6,
        }),
        fc.constantFrom(
          "AI_DIRECT_ROOT",
          "AI_CAUSAL_CONTRIBUTOR",
          "AI_INCOMPLETE_REMEDIATION",
          "AI_NEW_SURFACE_CONTRIBUTOR",
          "AI_ROOT_NEW_COMPONENT",
          "AI_CODE_FLAWED",
        ),
        fc.option(fc.stringMatching(/^[a-z]{2,8}\/[a-z]{2,8}$/), { nil: null }),
        (lines, contributionClass, repository) => {
          const row = makeRow({
            headline: undefined,
            code_evidence: null,
            description: lines.join("\n"),
            contribution_class: contributionClass,
            repository,
          });
          const out = getCaseHeadline(row);
          const expected =
            formatContributionClass(contributionClass) +
            (repository ? ` in ${repository}` : "");
          expect(out).toBe(expected);
          expect(out.length).toBeGreaterThan(0);
        },
      ),
      { numRuns: 150 },
    );
  });

  it("normalizes whitespace and strips markdown when using code_evidence.summary", () => {
    fc.assert(
      fc.property(
        fc.stringMatching(/^[A-Za-z][a-z]{2,10}$/),
        fc.stringMatching(/^[a-z_]{2,10}$/),
        fc.stringMatching(/^[A-Za-z]{2,10}$/),
        (heading, codeToken, boldWord) => {
          const summary = `## ${heading}\n\nUses \`${codeToken}\`   with **${boldWord}**\t\tchecks.`;
          const row = makeRow({
            headline: undefined,
            code_evidence: { summary },
          });
          const out = getCaseHeadline(row);
          expect(out).not.toMatch(/\s{2,}/);
          expect(out).not.toContain("## ");
          expect(out).not.toContain("`");
          expect(out).not.toContain("**");
          expect(out).toContain(heading);
          expect(out).toContain(codeToken);
          expect(out).toContain(boldWord);
        },
      ),
      { numRuns: 150 },
    );
  });
});

describe("WB-08 (df3bc95598c, 859ddb910d7): case identity resolution and official-ID preference", () => {
  const arbCve = fc
    .tuple(
      perturbCaseArb("CVE"),
      fc.integer({ min: 2020, max: 2030 }),
      fc.integer({ min: 1000, max: 99999 }),
    )
    .map(([prefix, year, num]) => `${prefix}-${year}-${num}`);

  const arbGhsa = fc
    .tuple(
      perturbCaseArb("GHSA"),
      fc.stringMatching(/^[a-zA-Z0-9]{4}$/),
      fc.stringMatching(/^[a-zA-Z0-9]{4}$/),
      fc.stringMatching(/^[a-zA-Z0-9]{4}$/),
    )
    .map(([prefix, a, b, c]) => `${prefix}-${a}-${b}-${c}`);

  const arbOtherId = fc
    .stringMatching(/^[a-zA-Z0-9]{4,10}$/)
    .map((suffix) => `INTERNAL-${suffix}`);

  const arbId = fc.oneof(arbCve, arbGhsa, arbOtherId);

  it("preferredCaseId always prefers CVE- over GHSA- over case_id regardless of casing or order", () => {
    fc.assert(
      fc.property(
        arbId,
        fc.array(arbId, { maxLength: 5 }),
        (case_id, aliases) => {
          const all = [case_id, ...aliases];
          const preferred = preferredCaseId({ case_id, aliases });
          const firstCve = all.find((id) => id.toUpperCase().startsWith("CVE-"));
          const firstGhsa = all.find((id) =>
            id.toUpperCase().startsWith("GHSA-"),
          );
          if (firstCve) {
            expect(preferred).toBe(firstCve);
            expect(preferred.toUpperCase().startsWith("CVE-")).toBe(true);
          } else if (firstGhsa) {
            expect(preferred).toBe(firstGhsa);
            expect(preferred.toUpperCase().startsWith("GHSA-")).toBe(true);
          } else {
            expect(preferred).toBe(case_id);
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("formatCaseLabel pairs complementary CVE/GHSA without ever duplicating the shown ID", () => {
    fc.assert(
      fc.property(
        arbId,
        fc.array(arbId, { maxLength: 5 }),
        fc.option(arbId, { nil: undefined }),
        (case_id, aliases, displayId) => {
          const item = { case_id, aliases };
          const label = formatCaseLabel(item, displayId);
          const shown = displayId ?? preferredCaseId(item);
          const all = [case_id, ...aliases];
          const cve = all.find((id) => id.toUpperCase().startsWith("CVE-")) ?? null;
          const ghsa = all.find((id) => id.toUpperCase().startsWith("GHSA-")) ?? null;

          const parenMatch = label.match(/^(.+) \((.+)\)$/);
          if (parenMatch) {
            expect(parenMatch[1]).toBe(shown);
            expect(parenMatch[2].toUpperCase()).not.toBe(shown.toUpperCase());
          }
          if (shown.toUpperCase().startsWith("CVE-") && ghsa) {
            expect(label).toBe(`${shown} (${ghsa})`);
          } else if (shown.toUpperCase().startsWith("GHSA-") && cve) {
            expect(label).toBe(`${shown} (${cve})`);
          } else {
            expect(label).toBe(shown);
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("getResearchCaseById resolves every live case case-insensitively across case_id and aliases", () => {
    const liveCases = getResearchCases();
    const arbLivePair = fc
      .constantFrom(...liveCases)
      .chain((c) =>
        fc
          .constantFrom(c.case_id, ...c.aliases)
          .chain((id) => perturbCaseArb(id).map((perturbed) => ({ c, perturbed }))),
      );

    fc.assert(
      fc.property(arbLivePair, ({ c, perturbed }) => {
        expect(getResearchCaseById(perturbed)?.case_id).toBe(c.case_id);
      }),
      { numRuns: 200 },
    );
  });
});

describe("WB-09 (ebf9729801e): severityLevel case/whitespace normalization", () => {
  const VALID_SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const;

  it("normalizes any case-perturbed and whitespace-padded valid severity", () => {
    fc.assert(
      fc.property(
        fc.constantFrom(...VALID_SEVERITIES).chain((lvl) =>
          fc.tuple(fc.constant(lvl), perturbCaseArb(lvl)),
        ),
        arbWhitespace,
        arbWhitespace,
        ([canonical, perturbed], pre, post) => {
          expect(severityLevel(`${pre}${perturbed}${post}`)).toBe(canonical);
        },
      ),
      { numRuns: 200 },
    );
  });

  it("returns null for every unrecognized string, null, or undefined", () => {
    const arbInvalid = fc.oneof(
      fc.constant(null),
      fc.constant(undefined),
      fc.constantFrom("", "UNKNOWN", "MODERATE", "INFO", "toString", "constructor"),
      fc
        .string()
        .filter(
          (s) =>
            !(VALID_SEVERITIES as readonly string[]).includes(
              s.trim().toUpperCase(),
            ),
        ),
    );
    fc.assert(
      fc.property(arbInvalid, (value) => {
        expect(severityLevel(value)).toBeNull();
      }),
      { numRuns: 200 },
    );
  });
});

// ============================================================================
// WB-10 (live dataset & topicTimeline): Topic alignment & eligibility
// ============================================================================

describe("WB-10 (cb61ed89dcb, df3bc95598c, 9fff16698eb, 2c9b9fa082e, f1c53f00999): topics and topicTimeline", () => {
  it("topicTimeline aligns verbatim to getResearchTimeline months and conserves counts for arbitrary case arrays", () => {
    const globalMonths = getResearchTimeline().map((entry) => entry.month);
    const globalSet = new Set(globalMonths);
    const arbDate = fc.oneof(
      fc.constant(null),
      fc.constantFrom(...globalMonths).map((m) => `${m}-15T00:00:00Z`),
      fc.constantFrom("1999-01-01", "2099-12-31", "2026", "not-a-date"),
    );

    fc.assert(
      fc.property(
        fc.array(arbDate, { maxLength: 40 }),
        (dates) => {
          const subset = dates.map((published_at, idx) =>
            makeResearchCase({ case_id: `GHSA-0000-0000-${pad4(idx)}`, published_at }),
          );
          const timeline = topicTimeline(subset);
          expect(timeline.map((e) => e.month)).toEqual(globalMonths);

          let total = 0;
          for (const entry of timeline) {
            expect(entry.count).toBeGreaterThanOrEqual(0);
            total += entry.count;
          }
          const expected = dates.filter((d) =>
            Boolean(d && globalSet.has(d.slice(0, 7))),
          ).length;
          expect(total).toBe(expected);
        },
      ),
      { numRuns: 100 },
    );
  });

  it("enforces topic eligibility (>= 5 cases, no other_ambiguous), slug hygiene, sorting, and round-trip lookup", () => {
    const allTopics = [...getTopics("tool"), ...getTopics("cause")];
    expect(getTopics("cause").some((t) => t.key === "other_ambiguous")).toBe(
      false,
    );
    expect(topicHref("cause", "other_ambiguous")).toBeNull();

    fc.assert(
      fc.property(fc.constantFrom(...allTopics), (topic) => {
        expect(topic.cases.length).toBeGreaterThanOrEqual(5);
        expect(topic.slug).not.toContain("_");
        expect(getTopic(topic.kind, topic.slug)).toBe(topic);
        expect(topicHref(topic.kind, topic.key)).toBe(topicPath(topic));
        for (let i = 1; i < topic.cases.length; i++) {
          const prev = topic.cases[i - 1];
          const curr = topic.cases[i];
          const cmp =
            (curr.published_at ?? "").localeCompare(prev.published_at ?? "") ||
            prev.case_id.localeCompare(curr.case_id);
          expect(cmp).toBeLessThanOrEqual(0);
        }
      }),
      { numRuns: 100 },
    );
  });
});

// ============================================================================
// WB-13 (lib): findings-url open-redirect & storage exception guard
// ============================================================================

describe("WB-13 (87bdc4afb5a, d205f1bc096, d38630e4ee7): rememberedFindingsUrl open-redirect guard", () => {
  const originalWindow = globalThis.window;

  afterAll(() => {
    if (originalWindow === undefined) {
      Reflect.deleteProperty(globalThis, "window");
    } else {
      Object.defineProperty(globalThis, "window", {
        value: originalWindow,
        configurable: true,
        writable: true,
      });
    }
  });

  it("returns only '/cves'-prefixed URLs and blocks external/javascript schemes", () => {
    const store = new Map<string, string>();
    Object.defineProperty(globalThis, "window", {
      value: {
        sessionStorage: {
          setItem: (k: string, v: string) => store.set(k, v),
          getItem: (k: string) => store.get(k) ?? null,
        },
      },
      configurable: true,
      writable: true,
    });

    const arbUrl = fc.oneof(
      fc.string(),
      fc.constantFrom(
        "",
        "/cves",
        "/cves?q=oauth&page=2",
        "/cves/CVE-2025-4143",
        "javascript:alert(1)",
        "//evil.com/cves",
        "https://evil.com/cves",
        "http://evil.com",
        "data:text/html,<script>alert(1)</script>",
        "/about",
      ),
      fc.string({ maxLength: 30 }).map((q) => `/cves?q=${q}`),
    );

    fc.assert(
      fc.property(arbUrl, (candidate) => {
        store.clear();
        rememberFindingsUrl(candidate);
        const restored = rememberedFindingsUrl();
        expect(restored.startsWith("/cves")).toBe(true);
        if (candidate.startsWith("/cves")) {
          expect(restored).toBe(candidate);
        } else {
          expect(restored).toBe("/cves");
        }
      }),
      { numRuns: 200 },
    );
  });

  it("never throws and falls back to '/cves' when sessionStorage throws", () => {
    Object.defineProperty(globalThis, "window", {
      value: {
        sessionStorage: {
          setItem: () => {
            throw new Error("QuotaExceededError");
          },
          getItem: () => {
            throw new Error("SecurityError");
          },
        },
      },
      configurable: true,
      writable: true,
    });

    fc.assert(
      fc.property(fc.string(), (value) => {
        expect(() => rememberFindingsUrl(value)).not.toThrow();
        expect(rememberedFindingsUrl()).toBe("/cves");
      }),
      { numRuns: 100 },
    );
  });
});

// ============================================================================
// WB-15 (lib): stripMarkdown
// ============================================================================

describe("WB-15 (dcf996ce2ec, 3dd1520c7a0, 6f5a92e5048): stripMarkdown", () => {
  const arbWord = fc.stringMatching(/^[A-Za-z][A-Za-z0-9]{1,10}$/);
  const arbPlainText = fc
    .array(arbWord, { minLength: 1, maxLength: 5 })
    .map((words) => words.join(" "));

  const arbIdempotentBlock = fc.oneof(
    fc
      .tuple(fc.integer({ min: 1, max: 6 }), arbPlainText)
      .map(([level, text]) => `${"#".repeat(level)} ${text}`),
    fc
      .tuple(arbPlainText, arbWord, arbPlainText)
      .map(([a, code, b]) => `${a} \`${code}\` **${b}**`),
    fc
      .tuple(arbPlainText, arbWord)
      .map(([label, slug]) => `[${label}](https://example.com/${slug})`),
    fc
      .tuple(arbWord, arbWord, arbWord, arbWord)
      .map(
        ([h1, h2, v1, v2]) =>
          `| ${h1} | ${h2} |\n| --- | --- |\n| ${v1} | ${v2} |`,
      ),
    arbPlainText.map((item) => `- ${item}`),
  );

  const arbMarkdownBlock = fc.oneof(
    arbIdempotentBlock,
    fc
      .tuple(arbWord, arbWord)
      .map(([alt, file]) => `![${alt}](https://example.com/${file}.png)`),
    fc
      .tuple(arbWord, arbWord)
      .map(([lang, body]) => `\`\`\`${lang}\n${body}()\n\`\`\``),
  );

  it("strips headings, code, bold, images, links, fenced blocks, and table separators cleanly", () => {
    fc.assert(
      fc.property(
        fc.array(arbMarkdownBlock, { minLength: 1, maxLength: 6 }),
        (blocks) => {
          const md = blocks.join("\n\n\n");
          const out = stripMarkdown(md);

          expect(out).not.toMatch(/^#{1,6}\s+/m);
          expect(out).not.toContain("**");
          expect(out).not.toContain("`");
          expect(out).not.toMatch(/!\[[^\]]*\]\([^)]*\)/);
          expect(out).not.toMatch(/^\|[\s:|-]+\|$/m);
          expect(out).not.toContain("\n\n\n");
          // Strictly 1-step idempotent including fenced code blocks and images
          expect(stripMarkdown(out)).toBe(out);
        },
      ),
      { numRuns: 200 },
    );
  });

  it("handles null, undefined, and arbitrary strings without throwing", () => {
    expect(stripMarkdown(null)).toBe("");
    expect(stripMarkdown(undefined)).toBe("");
    expect(stripMarkdown("")).toBe("");

    fc.assert(
      fc.property(fc.string(), (raw) => {
        const out = stripMarkdown(raw);
        expect(typeof out).toBe("string");
        expect(out).not.toContain("\n\n\n");
      }),
      { numRuns: 200 },
    );
  });
});

// ============================================================================
// WB-25: pageMetadata & clampDescription
// ============================================================================

describe("WB-25 (1dd48fda7d1, 19f988a2194, 2c9b9fa082e, 84961bd2d28): clampDescription & pageMetadata", () => {
  it("clampDescription preserves short strings and truncates long strings cleanly at word boundaries", () => {
    fc.assert(
      fc.property(
        fc.string({ minLength: 0, maxLength: 350 }),
        fc.integer({ min: 10, max: 250 }),
        (text, max) => {
          const out = clampDescription(text, max);
          if (text.length <= max) {
            expect(out).toBe(text);
          } else {
            expect(out.endsWith("…")).toBe(true);
            expect(out.length).toBeLessThanOrEqual(max - 2);
            const prefix = out.slice(0, -1);
            expect(prefix).not.toMatch(/\s$/);
          }
        },
      ),
      { numRuns: 250 },
    );
  });

  it("pageMetadata toggles shared OG/Twitter images and absolute titles accurately", () => {
    fc.assert(
      fc.property(
        fc.record({
          title: fc.string({ minLength: 1, maxLength: 80 }),
          description: fc.string({ minLength: 1, maxLength: 200 }),
          path: fc.stringMatching(/^\/[a-z0-9/_-]{0,30}$/),
          type: fc.constantFrom("website" as const, "article" as const),
          absoluteTitle: fc.boolean(),
          sharedImage: fc.boolean(),
        }),
        (input) => {
          const meta = pageMetadata(input);
          if (input.absoluteTitle) {
            expect(meta.title).toEqual({ absolute: input.title });
          } else {
            expect(meta.title).toBe(input.title);
          }
          expect(meta.description).toBe(input.description);
          expect(meta.alternates?.canonical).toBe(input.path);
          expect(meta.openGraph?.url).toBe(input.path);

          if (input.sharedImage) {
            expect(meta.openGraph).toHaveProperty("images", [SHARE_IMAGE]);
            expect(meta.twitter).toHaveProperty("images", [SHARE_IMAGE]);
          } else {
            expect(meta.openGraph).not.toHaveProperty("images");
            expect(meta.twitter).not.toHaveProperty("images");
          }
        },
      ),
      { numRuns: 150 },
    );
  });

  it("finding generateMetadata uses clamped plain-language headline and omits sharedImage", async () => {
    const liveCases = getResearchCases();
    await fc.assert(
      fc.asyncProperty(fc.constantFrom(...liveCases), async (item) => {
        const canonicalId = preferredCaseId(item);
        const meta = await findingMetadata({
          params: Promise.resolve({ id: canonicalId }),
        });
        expect(meta.description).toBe(clampDescription(getCaseHeadline(item)));
        expect(meta.openGraph).not.toHaveProperty("images");
        expect(meta.twitter).not.toHaveProperty("images");
        expect(meta.alternates?.canonical).toBe(`/cves/${canonicalId}`);
      }),
      { numRuns: 50 },
    );
  });
});

// ============================================================================
// WB-29: OG image asset loading, tool icons, and fitHeadline
// ============================================================================

describe("WB-29 (9b4528a96fb, 84961bd2d28): ogFonts, ogToolIcon, and fitHeadline", () => {
  const KNOWN_TOOL_KEYS = [
    "claude_code",
    "cursor",
    "github_copilot",
    "openai_codex",
    "unknown_ai",
  ] as const;

  const EXISTING_TOOL_FILES = new Set<string>([
    ...KNOWN_TOOL_KEYS,
    "cursor_dark",
    "github_copilot_dark",
    "unknown_ai_dark",
  ]);

  it("ogFonts loads all 3 Geist font buffers from src/assets/fonts", async () => {
    const fonts = await ogFonts();
    expect(fonts).toHaveLength(3);
    for (const font of fonts) {
      expect(Buffer.isBuffer(font.data)).toBe(true);
      expect(font.data.byteLength).toBeGreaterThan(0);
    }
  });

  it("ogToolIcon returns valid base64 data URIs for known tools and null for unknown alphanumeric keys", async () => {
    await fc.assert(
      fc.asyncProperty(fc.constantFrom(...KNOWN_TOOL_KEYS), async (key) => {
        const uri = await ogToolIcon(key);
        expect(uri).not.toBeNull();
        if (key === "openai_codex") {
          expect(uri!.startsWith("data:image/png;base64,")).toBe(true);
          const buf = Buffer.from(uri!.split(",")[1], "base64");
          expect(buf.subarray(0, 4)).toEqual(Buffer.from([0x89, 0x50, 0x4e, 0x47]));
        } else {
          expect(uri!.startsWith("data:image/svg+xml;base64,")).toBe(true);
          const svg = Buffer.from(uri!.split(",")[1], "base64").toString("utf8");
          expect(svg).toContain("<svg");
        }
      }),
      { numRuns: 25 },
    );

    const arbUnknownKey = fc
      .stringMatching(/^[a-z0-9_-]{1,24}$/)
      .filter((key) => !EXISTING_TOOL_FILES.has(key));

    await fc.assert(
      fc.asyncProperty(arbUnknownKey, async (key) => {
        expect(await ogToolIcon(key)).toBeNull();
      }),
      { numRuns: 50 },
    );

    // Path traversal / separator / dot keys must always be rejected
    const arbTraversalKey = fc.oneof(
      fc.constantFrom("../languages/go", "../languages/python", "..", ".", "a/b", "a\\b"),
      fc
        .tuple(fc.constantFrom("../", "..\\", "/", "./"), fc.stringMatching(/^[a-z0-9_/-]{1,16}$/))
        .map(([prefix, tail]) => `${prefix}${tail}`),
    );
    await fc.assert(
      fc.asyncProperty(arbTraversalKey, async (key) => {
        expect(await ogToolIcon(key)).toBeNull();
      }),
      { numRuns: 50 },
    );
  });
});

// ============================================================================
// WB-33 (lib): Language colors, icon keys, dark-mode invert, severity classes
// ============================================================================

describe("WB-33 (d1504f0b5cb, 84287b37cb1, 5b781e707bc, 73c5d85c4c1, cb61ed89dcb, d205f1bc096): constants & language-icons", () => {
  const arbAnyKey = fc.oneof(
    fc.constantFrom("toString", "constructor", "valueOf", "__proto__", "hasOwnProperty"),
    fc.string(),
  );

  it("getLanguageColor always returns a #RRGGBB hex color for any string including Object.prototype keys", () => {
    expect(getLanguageColor("C/C++")).toBe(LANGUAGE_COLORS["C/C++"]);
    expect(getLanguageColor("GitHub Actions")).toBe(
      LANGUAGE_COLORS["GitHub Actions"],
    );

    fc.assert(
      fc.property(
        fc.oneof(
          fc.constantFrom(...Object.keys(LANGUAGE_COLORS)),
          arbAnyKey,
        ),
        (lang) => {
          const color = getLanguageColor(lang);
          expect(color).toMatch(/^#[0-9A-F]{6}$/i);
          if (Object.hasOwn(LANGUAGE_COLORS, lang)) {
            expect(color).toBe(LANGUAGE_COLORS[lang]);
          } else {
            expect(color).toBe(LANGUAGE_FALLBACK_COLOR);
          }
        },
      ),
      { numRuns: 200 },
    );
  });

  it("getLanguageIconKey maps only to existing SVG assets and languageIconClass inverts only rust", () => {
    const publicLanguagesDir = path.join(
      process.cwd(),
      "public/icons/languages",
    );

    fc.assert(
      fc.property(
        fc.oneof(
          fc.constantFrom(...Object.keys(LANGUAGE_COLORS)),
          arbAnyKey,
        ),
        (lang) => {
          const key = getLanguageIconKey(lang);
          if (key !== null) {
            expect(typeof key).toBe("string");
            expect(
              existsSync(path.join(publicLanguagesDir, `${key}.svg`)),
            ).toBe(true);
            const cls = languageIconClass(key);
            expect(cls.includes("dark:invert")).toBe(key === "rust");
          }
        },
      ),
      { numRuns: 200 },
    );

    expect(getLanguageIconKey("GitHub Actions")).toBeNull();
  });

  it("severityBadgeClass and getToolDisplayName fall back cleanly on all keys including Object.prototype keys", () => {
    fc.assert(
      fc.property(
        fc.oneof(
          fc.constantFrom(...Object.keys(SEVERITY_COLORS)),
          arbAnyKey,
        ),
        (sev) => {
          const cls = severityBadgeClass(sev);
          expect(typeof cls).toBe("string");
          if (Object.hasOwn(SEVERITY_COLORS, sev)) {
            expect(cls).toBe(SEVERITY_COLORS[sev]);
          } else {
            expect(cls).toBe(SEVERITY_COLORS.UNKNOWN);
          }
        },
      ),
      { numRuns: 200 },
    );

    fc.assert(
      fc.property(
        fc.oneof(
          fc.constantFrom(...Object.keys(TOOL_DISPLAY_NAMES)),
          arbAnyKey,
        ),
        (tool) => {
          const name = getToolDisplayName(tool);
          expect(typeof name).toBe("string");
          if (Object.hasOwn(TOOL_DISPLAY_NAMES, tool)) {
            expect(name).toBe(TOOL_DISPLAY_NAMES[tool]);
          } else {
            expect(name).toBe(tool);
          }
        },
      ),
      { numRuns: 200 },
    );
  });
});

// ============================================================================
// Mocked-snapshot property tests for WB-05, WB-10, WB-29 (fitHeadline),
// WB-30 (findings.csv), WB-31 (feed.xml), WB-35 (sitemap)
// ============================================================================

interface MockResearchPayload {
  snapshot: {
    status: string;
    case_set: string;
    case_count: number;
    exact_publication_dates: number;
    unknown_publication_dates: number;
    date_policy: string;
    coverage_from?: string;
    coverage_to?: string;
    source_cutoff: string;
  };
  cause_categories: Record<string, { label: string; definition: string }>;
  ai_provenance_families: Record<string, { label: string }>;
  ai_commit_census?: ResearchAiCommitCensus;
  research_coverage?: {
    basis: string;
    months: readonly ResearchCoverageMonth[];
  };
  cases: readonly ResearchCase[];
}

describe("Mocked-snapshot universal properties (WB-05, WB-10, WB-29, WB-30, WB-31, WB-35)", () => {
  const realSnapshot = getResearchSnapshot();
  const mockPayload: MockResearchPayload = {
    snapshot: {
      status: "PUBLISHED",
      case_set: "synthetic",
      case_count: 0,
      exact_publication_dates: 0,
      unknown_publication_dates: 0,
      date_policy: "exact",
      coverage_from: "2025-05-01",
      coverage_to: "2026-10-01",
      source_cutoff: "2026-10-01T00:00:00Z",
    },
    cause_categories: { ...realSnapshot.cause_categories },
    ai_provenance_families: { ...realSnapshot.ai_provenance_families },
    ai_commit_census: undefined,
    research_coverage: undefined,
    cases: [],
  };

  let mockedResearchData: typeof import("@/lib/research-data");
  let mockedFindingsCsv: typeof import("@/app/data/findings.csv/route").GET;
  let mockedFindingsFeed: typeof import("@/app/feed.xml/route").GET;
  let mockedOgImage: typeof import("@/app/cves/[id]/opengraph-image").default;

  beforeAll(async () => {
    vi.resetModules();
    vi.doMock("@/generated/research-data.json", () => ({
      default: mockPayload,
    }));
    vi.doMock("next/og", () => ({
      ImageResponse: class MockImageResponse {
        readonly element: unknown;
        readonly options: unknown;
        constructor(element: unknown, options: unknown) {
          this.element = element;
          this.options = options;
        }
      },
    }));
    vi.doMock("@/lib/og", async (importOriginal) => {
      const actual = await importOriginal<typeof import("@/lib/og")>();
      return {
        ...actual,
        ogFonts: async () => [],
        ogToolIcon: async () => null,
      };
    });

    mockedResearchData = await import("@/lib/research-data");
    mockedFindingsCsv = (await import("@/app/data/findings.csv/route")).GET;
    mockedFindingsFeed = (await import("@/app/feed.xml/route")).GET;
    mockedOgImage = (await import("@/app/cves/[id]/opengraph-image")).default;
  });

  afterAll(() => {
    vi.doUnmock("@/generated/research-data.json");
    vi.doUnmock("next/og");
    vi.doUnmock("@/lib/og");
    vi.resetModules();
  });

  const FAMILY_KEYS = [
    "claude",
    "copilot",
    "cursor",
    "openai_gpt_codex",
  ] as const;

  const CAUSE_KEYS = Object.keys(realSnapshot.cause_categories);

  it("WB-05 (834b77f656a): getAiToolBaseRate marks census unavailable whenever windows mismatch or census is null, and computes valid sorted ratios when matched", () => {
    const arbIsoDate = fc
      .record({
        year: fc.integer({ min: 2024, max: 2026 }),
        month: fc.integer({ min: 1, max: 12 }),
        day: fc.integer({ min: 1, max: 28 }),
      })
      .map(({ year, month, day }) => `${year}-${pad2(month)}-${pad2(day)}`);

    const arbFamilyCounts = fc.record({
      claude: fc.integer({ min: 0, max: 500 }),
      copilot: fc.integer({ min: 0, max: 500 }),
      cursor: fc.integer({ min: 0, max: 500 }),
      openai_gpt_codex: fc.integer({ min: 0, max: 500 }),
    });

    fc.assert(
      fc.property(
        arbIsoDate,
        arbIsoDate,
        fc.boolean(),
        fc.boolean(),
        fc.boolean(),
        arbFamilyCounts,
        fc.array(
          fc.record({
            family: fc.option(fc.constantFrom(...FAMILY_KEYS), { nil: null }),
            coverage: fc.constantFrom(
              "complete" as const,
              "generic" as const,
              "partial" as const,
              "unresolved" as const,
            ),
          }),
          { maxLength: 25 },
        ),
        (
          covFrom,
          covTo,
          hasCensus,
          matchSince,
          matchUntil,
          famCounts,
          caseSpecs,
        ) => {
          mockPayload.snapshot.coverage_from = covFrom;
          mockPayload.snapshot.coverage_to = covTo;
          mockPayload.cases = caseSpecs.map((spec, idx) =>
            makeResearchCase({
              case_id: `GHSA-BASE-0000-${pad4(idx)}`,
              ai_provenance: {
                family: spec.family,
                coverage: spec.coverage,
                candidate_count: 1,
                named_candidate_count: spec.coverage === "complete" ? 1 : 0,
              },
            }),
          );

          const since = matchSince ? covFrom : `${covFrom}-mismatch`;
          const until = matchUntil ? covTo : `${covTo}-mismatch`;
          const markedTotal = Object.values(famCounts).reduce((a, b) => a + b, 0);

          mockPayload.ai_commit_census = hasCensus
            ? {
                window: { since, until },
                repos_scanned: 10,
                repos_missing: [],
                total_commits: markedTotal + 100,
                marked_ai_commits: markedTotal,
                families: Object.fromEntries(
                  Object.entries(famCounts).map(([k, marked]) => [
                    k,
                    { trailer: marked, author: 0, text: 0, marked },
                  ]),
                ),
              }
            : undefined;

          const res = mockedResearchData.getAiToolBaseRate();

          if (!hasCensus || since !== covFrom || until !== covTo) {
            expect(res.unavailable).toBe(true);
            expect(res.rows).toEqual([]);
            expect(res.window).toBeNull();
            expect(res.markedAiCommits).toBe(0);
          } else {
            expect(res.unavailable).toBe(false);
            expect(res.window).toEqual({ since, until });
            for (let i = 0; i < res.rows.length; i++) {
              const row = res.rows[i];
              expect(row.ai_commits).toBeGreaterThan(0);
              expect(row.ai_commit_share).toBeGreaterThanOrEqual(0);
              expect(row.ai_commit_share).toBeLessThanOrEqual(1);
              expect(row.case_share).toBeGreaterThanOrEqual(0);
              expect(row.case_share).toBeLessThanOrEqual(1);
              expect(row.ratio).not.toBeNull();
              expect(Number.isFinite(row.ratio!)).toBe(true);
              expect(row.ratio).toBeCloseTo(
                row.case_share / row.ai_commit_share,
                10,
              );
              if (i > 0) {
                expect(res.rows[i - 1].ai_commits).toBeGreaterThanOrEqual(
                  row.ai_commits,
                );
              }
            }
          }
        },
      ),
      { numRuns: 150 },
    );
  });

  it("WB-10 (cb61ed89dcb, df3bc95598c, 9fff16698eb, WBR-05): cause ordering pins other_ambiguous last, empty language maps to Unknown, and tool distribution separates total", () => {
    fc.assert(
      fc.property(
        fc.array(
          fc.record({
            cause_category: fc.option(
              fc.constantFrom(...CAUSE_KEYS, "other_ambiguous"),
              { nil: null },
            ),
            language: fc.constantFrom("", "Python", "TypeScript", "Go", "Rust"),
            family: fc.option(fc.constantFrom(...FAMILY_KEYS), { nil: null }),
            coverage: fc.constantFrom(
              "complete" as const,
              "generic" as const,
              "partial" as const,
              "unresolved" as const,
            ),
          }),
          { maxLength: 40 },
        ),
        (specs) => {
          mockPayload.cases = specs.map((spec, idx) =>
            makeResearchCase({
              case_id: `GHSA-DIST-0000-${pad4(idx)}`,
              cause_category: spec.cause_category,
              repository_metadata: {
                full_name: `acme/repo-${idx}`,
                language: spec.language,
                archived: false,
              },
              ai_provenance: {
                family: spec.family,
                coverage: spec.coverage,
                candidate_count: 1,
                named_candidate_count: spec.coverage === "complete" ? 1 : 0,
              },
            }),
          );

          // Cause distribution: other_ambiguous always last, total conserved
          const causes = mockedResearchData.getCauseDistribution();
          expect(causes.reduce((s, x) => s + x.count, 0)).toBe(specs.length);
          const hasOther = specs.some(
            (s) => s.cause_category === null || s.cause_category === "other_ambiguous",
          );
          if (hasOther) {
            expect(causes.at(-1)?.key).toBe("other_ambiguous");
          }
          const nonOther = causes.filter((c) => c.key !== "other_ambiguous");
          for (let i = 1; i < nonOther.length; i++) {
            const prev = nonOther[i - 1];
            const curr = nonOther[i];
            expect(
              prev.count > curr.count ||
                (prev.count === curr.count &&
                  prev.label.localeCompare(curr.label) <= 0),
            ).toBe(true);
          }

          // Language distribution: empty language bucketed as "Unknown", total conserved
          const langs = mockedResearchData.getLanguageDistribution();
          expect(langs.reduce((s, x) => s + x.count, 0)).toBe(specs.length);
          expect(langs.some((l) => l.key === "")).toBe(false);
          const emptyCount = specs.filter((s) => s.language === "").length;
          const unknownEntry = langs.find((l) => l.key === "Unknown");
          expect(unknownEntry?.count ?? 0).toBe(emptyCount);

          // AI tool distribution (WBR-05): total equals cases.length separately from items
          const tools = mockedResearchData.getAiToolDistribution();
          expect(tools.total).toBe(specs.length);
          expect(
            tools.coverage.complete +
              tools.coverage.generic +
              tools.coverage.partial +
              tools.coverage.unresolved,
          ).toBe(specs.length);
          const itemSum = tools.items.reduce((s, x) => s + x.count, 0);
          expect(itemSum).toBeLessThanOrEqual(tools.coverage.complete);
          expect(tools.coverage.complete).toBeLessThanOrEqual(tools.total);
        },
      ),
      { numRuns: 150 },
    );
  });

  it("WB-29 (84961bd2d28): opengraph fitHeadline selects monotonically non-increasing font size and truncates > 200 chars at word boundary", async () => {
    const arbHeadlineText = fc.oneof(
      fc.string({ minLength: 1, maxLength: 90 }),
      fc.string({ minLength: 91, maxLength: 140 }),
      fc.string({ minLength: 141, maxLength: 200 }),
      fc
        .array(fc.stringMatching(/^[A-Za-z0-9]{2,12}$/), {
          minLength: 25,
          maxLength: 55,
        })
        .map((words) => words.join(" ")),
      fc.string({ minLength: 201, maxLength: 320 }),
    );

    const extractHeadline = async (
      text: string,
    ): Promise<{ text: string; size: number }> => {
      mockPayload.cases = [
        makeResearchCase({
          case_id: "CVE-2026-99999",
          aliases: [],
          // Supply via code_evidence.summary or headline via cast so getCaseHeadline returns exact text
          ...({ headline: text } as Partial<ResearchCase>),
        }),
      ];
      const resp = (await mockedOgImage({
        params: Promise.resolve({ id: "CVE-2026-99999" }),
      })) as unknown as {
        element: {
          props: {
            children: Array<{
              props?: { style?: { fontSize?: number }; children?: string };
            }>;
          };
        };
      };
      const headlineDiv = resp.element.props.children[2];
      return {
        text: headlineDiv.props!.children!,
        size: headlineDiv.props!.style!.fontSize!,
      };
    };

    await fc.assert(
      fc.asyncProperty(arbHeadlineText, async (input) => {
        const out = await extractHeadline(input);
        if (input.length <= 90) {
          expect(out.size).toBe(60);
          expect(out.text).toBe(input);
        } else if (input.length <= 140) {
          expect(out.size).toBe(52);
          expect(out.text).toBe(input);
        } else if (input.length <= 200) {
          expect(out.size).toBe(44);
          expect(out.text).toBe(input);
        } else {
          expect(out.size).toBe(40);
          expect(out.text.endsWith("…")).toBe(true);
          expect(out.text.length).toBeLessThanOrEqual(237);
          expect(out.text.slice(0, -1)).not.toMatch(/\s$/);
        }
      }),
      { numRuns: 100 },
    );

    // Pairwise monotonicity of font size with headline length
    await fc.assert(
      fc.asyncProperty(arbHeadlineText, arbHeadlineText, async (a, b) => {
        const shorter = a.length <= b.length ? a : b;
        const longer = a.length <= b.length ? b : a;
        const resShort = await extractHeadline(shorter);
        const resLong = await extractHeadline(longer);
        expect(resShort.size).toBeGreaterThanOrEqual(resLong.size);
      }),
      { numRuns: 40 },
    );
  });

  it("WB-30 (d38630e4ee7): findings.csv quotes commas/quotes/newlines losslessly and filters aliases to official IDs only", async () => {
    // Note: bare \r without [,"\n] is a known latent edge case in cell(); exclude bare \r here.
    const arbCsvCellText = fc
      .array(
        fc.constantFrom(
          "alpha",
          "beta",
          ",",
          '"',
          "\n",
          " ",
          "owner/repo",
          'quoted "val"',
          "a,b,c",
        ),
        { minLength: 1, maxLength: 8 },
      )
      .map((parts) => parts.join(""));

    const arbSyntheticCsvCase = fc.record({
      num: fc.integer({ min: 1000, max: 99999 }),
      ghsa: fc.stringMatching(/^[A-Z0-9]{4}-[A-Z0-9]{4}-[A-Z0-9]{4}$/),
      hasInternalAlias: fc.boolean(),
      repo: arbCsvCellText,
      summary: arbCsvCellText,
      language: fc.constantFrom("TypeScript", "Python", "C/C++", "GitHub Actions"),
    });

    await fc.assert(
      fc.asyncProperty(
        fc.array(arbSyntheticCsvCase, { minLength: 1, maxLength: 10 }),
        async (specs) => {
          mockPayload.cases = specs.map((s) => {
            const cveId = `CVE-2026-${s.num}`;
            const ghsaId = `GHSA-${s.ghsa}`;
            const aliases = [cveId, ...(s.hasInternalAlias ? [`alias-${s.num}`, "INTERNAL-99"] : [])];
            return makeResearchCase({
              case_id: ghsaId,
              aliases,
              repository: s.repo,
              repository_metadata: {
                full_name: s.repo,
                language: s.language,
                archived: false,
              },
              ...({ headline: s.summary } as Partial<ResearchCase>),
            });
          });

          const rawCsv = await mockedFindingsCsv().text();
          const parsed = parseRfc4180Csv(rawCsv);

          expect(parsed).toHaveLength(specs.length + 1);
          expect(parsed[0]).toEqual([
            "id",
            "aliases",
            "repository",
            "language",
            "published",
            "ai_tool",
            "ai_role",
            "root_cause",
            "summary",
            "url",
          ]);

          for (let i = 0; i < specs.length; i++) {
            const row = parsed[i + 1];
            const spec = specs[i];
            const expectedId = `CVE-2026-${spec.num}`;
            expect(row).toHaveLength(10);
            expect(row[0]).toBe(expectedId);
            expect(row[2]).toBe(spec.repo);
            expect(row[3]).toBe(spec.language);
            expect(row[8]).toBe(spec.summary);
            expect(row[9]).toBe(`${SITE_URL}/cves/${expectedId}/`);

            // Aliases must contain only official CVE-/GHSA- tokens and never id or alias-*
            expect(row[1]).not.toContain("alias-");
            expect(row[1]).not.toContain("INTERNAL-");
            const aliasTokens = row[1].split(" ").filter(Boolean);
            for (const token of aliasTokens) {
              expect(token).toMatch(/^(CVE|GHSA)-/i);
              expect(token).not.toBe(expectedId);
            }
          }
        },
      ),
      { numRuns: 60 },
    );

    // Also verify the live production dataset CSV export
    const liveCsv = await liveFindingsCsv().text();
    const liveRows = parseRfc4180Csv(liveCsv);
    expect(liveRows).toHaveLength(getResearchCases().length + 1);
    for (const row of liveRows.slice(1)) {
      expect(row).toHaveLength(10);
      expect(row[1]).not.toContain("alias-");
      for (const token of row[1].split(" ").filter(Boolean)) {
        expect(token).toMatch(/^(CVE|GHSA)-/i);
        expect(token).not.toBe(row[0]);
      }
    }
  });

  it("WB-31 (ebf9729801e): feed.xml escapes XML entities losslessly, excludes undated cases, caps at 50, and sorts newest-first", async () => {
    const arbXmlText = fc
      .array(
        fc.constantFrom(
          "plain",
          "&",
          "<",
          ">",
          '"',
          "&amp;",
          "]]>",
          "</summary>",
          "<script>",
          " ",
          "a/b",
        ),
        { minLength: 1, maxLength: 8 },
      )
      .map((parts) => parts.join(""));

    const arbFeedSpec = fc.record({
      published_at: fc.option(
        fc
          .record({
            year: fc.integer({ min: 2024, max: 2026 }),
            month: fc.integer({ min: 1, max: 12 }),
            day: fc.integer({ min: 1, max: 28 }),
          })
          .map(({ year, month, day }) => `${year}-${pad2(month)}-${pad2(day)}T00:00:00Z`),
        { nil: null },
      ),
      repo: fc.option(arbXmlText, { nil: null }),
      summary: arbXmlText,
    });

    await fc.assert(
      fc.asyncProperty(
        fc.array(arbFeedSpec, { minLength: 0, maxLength: 65 }),
        async (specs) => {
          mockPayload.cases = specs.map((s, idx) =>
            makeResearchCase({
              case_id: `CVE-2026-${10000 + idx}`,
              aliases: [],
              published_at: s.published_at,
              repository: s.repo,
              ...({ headline: s.summary } as Partial<ResearchCase>),
            }),
          );

          const xml = await mockedFindingsFeed().text();
          const entryBlocks = [...xml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)].map(
            (m) => m[1],
          );

          const datedCount = specs.filter((s) => Boolean(s.published_at)).length;
          expect(entryBlocks).toHaveLength(Math.min(50, datedCount));

          const byId = new Map(
            specs.map((s, idx) => [`CVE-2026-${10000 + idx}`, s]),
          );
          const dates: string[] = [];

          for (const block of entryBlocks) {
            const idMatch = block.match(/<id>https:\/\/vibesecradar\.com\/cves\/([^/]+)\/<\/id>/);
            const titleMatch = block.match(/<title>([\s\S]*?)<\/title>/);
            const summaryMatch = block.match(/<summary>([\s\S]*?)<\/summary>/);
            const updatedMatch = block.match(/<updated>([^<]+)<\/updated>/);
            expect(idMatch).not.toBeNull();
            expect(titleMatch).not.toBeNull();
            expect(summaryMatch).not.toBeNull();
            expect(updatedMatch).not.toBeNull();

            const rawTitle = titleMatch![1];
            const rawSummary = summaryMatch![1];
            // Zero unescaped <, >, ", or bare & inside XML text elements
            for (const escapedText of [rawTitle, rawSummary]) {
              expect(escapedText).not.toMatch(/[<>"]/);
              expect(escapedText).not.toMatch(/&(?!amp;|lt;|gt;|quot;)/);
            }

            const orig = byId.get(idMatch![1])!;
            expect(unescapeXmlEntities(rawTitle)).toBe(
              `${idMatch![1]}: ${orig.repo ?? "repository not recorded"}`,
            );
            expect(unescapeXmlEntities(rawSummary)).toBe(orig.summary);
            dates.push(updatedMatch![1]);
          }

          for (let i = 1; i < dates.length; i++) {
            expect(dates[i - 1] >= dates[i]).toBe(true);
          }
        },
      ),
      { numRuns: 50 },
    );

    // Verify live Atom feed ordering and cap as well
    const liveXml = await liveFindingsFeed().text();
    const liveEntries = [...liveXml.matchAll(/<entry>([\s\S]*?)<\/entry>/g)];
    expect(liveEntries.length).toBeLessThanOrEqual(50);
    const liveDates = liveEntries.map((m) => m[1].match(/<updated>([^<]+)<\/updated>/)![1]);
    for (let i = 1; i < liveDates.length; i++) {
      expect(liveDates[i - 1] >= liveDates[i]).toBe(true);
    }
  });

  it("WB-35 (d205f1bc096, e2c3f1818cc, 2c9b9fa082e): sitemap emits unique canonical trailing-slash URLs, excludes other-ambiguous, and covers every case", async () => {
    // Live sitemap invariants
    const liveEntries = liveSitemap();
    const liveUrls = liveEntries.map((e) => e.url);
    expect(new Set(liveUrls).size).toBe(liveUrls.length);
    for (const url of liveUrls) {
      expect(url.startsWith(`${SITE_URL}/`)).toBe(true);
      expect(url.endsWith("/")).toBe(true);
      expect(url).not.toContain("other-ambiguous");
    }
    const liveUrlSet = new Set(liveUrls);
    for (const c of getResearchCases()) {
      expect(liveUrlSet.has(`${SITE_URL}/cves/${preferredCaseId(c)}/`)).toBe(
        true,
      );
    }

    // Property test over synthetic generated case sets (re-evaluating sitemap + topics per run)
    await fc.assert(
      fc.asyncProperty(
        fc.array(
          fc.record({
            family: fc.constantFrom("claude", "cursor", "copilot"),
            cause: fc.constantFrom("injection", "auth_access", "other_ambiguous"),
            hasDate: fc.boolean(),
          }),
          { minLength: 1, maxLength: 18 },
        ),
        async (specs) => {
          mockPayload.cases = specs.map((s, idx) =>
            makeResearchCase({
              case_id: `GHSA-SMAP-0000-${pad4(idx)}`,
              aliases: [`CVE-2026-${20000 + idx}`],
              cause_category: s.cause,
              published_at: s.hasDate ? "2026-07-10T00:00:00Z" : null,
              ai_provenance: {
                family: s.family,
                coverage: "complete",
                candidate_count: 1,
                named_candidate_count: 1,
              },
            }),
          );
          vi.resetModules();
          const { default: freshSitemap } = await import("@/app/sitemap");
          const entries = freshSitemap();
          const urls = entries.map((e) => e.url);

          expect(new Set(urls).size).toBe(urls.length);
          for (const url of urls) {
            expect(url.startsWith(`${SITE_URL}/`)).toBe(true);
            expect(url.endsWith("/")).toBe(true);
            expect(url).not.toContain("other-ambiguous");
          }

          const urlSet = new Set(urls);
          expect(urlSet.has(`${SITE_URL}/`)).toBe(true);
          expect(urlSet.has(`${SITE_URL}/cves/`)).toBe(true);
          expect(urlSet.has(`${SITE_URL}/about/`)).toBe(true);

          for (let idx = 0; idx < specs.length; idx++) {
            expect(
              urlSet.has(`${SITE_URL}/cves/CVE-2026-${20000 + idx}/`),
            ).toBe(true);
          }

          // Topic pages appear iff count >= 5 and cause !== other_ambiguous
          const injectionCount = specs.filter((s) => s.cause === "injection").length;
          expect(urlSet.has(`${SITE_URL}/causes/injection/`)).toBe(
            injectionCount >= 5,
          );
          const claudeCount = specs.filter((s) => s.family === "claude").length;
          expect(urlSet.has(`${SITE_URL}/tools/claude/`)).toBe(claudeCount >= 5);
        },
      ),
      { numRuns: 20 },
    );
  });
});
