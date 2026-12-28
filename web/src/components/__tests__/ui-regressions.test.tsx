import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";

import ErrorPage from "@/app/error";
import Loading from "@/app/loading";
import AboutPage from "@/app/about/page";
import CvesPage, { metadata as cvesMetadata } from "@/app/cves/page";
import {
  generateMetadata as causeMetadata,
  generateStaticParams as causeParams,
} from "@/app/causes/[slug]/page";
import ToolPage from "@/app/tools/[slug]/page";
import CveDetailPage, {
  generateMetadata,
  generateStaticParams,
} from "@/app/cves/[id]/page";
import { generateStaticParams as imageParams } from "@/app/cves/[id]/opengraph-image";
import sitemap from "@/app/sitemap";
import { GET as findingsCsv } from "@/app/data/findings.csv/route";
import { GET as findingsFeed } from "@/app/feed.xml/route";
import { JsonLd } from "@/components/json-ld";
import { SeverityLabel } from "@/components/severity-label";
import HomePage from "@/app/page";
import { CanonicalCaseEvidence } from "@/components/canonical-case-evidence";
import { getIconDimensions } from "@/components/tool-icon";
import {
  filterResearchCases,
  ResearchCaseExplorer,
} from "@/components/research-case-explorer";
import { ResearchCaseTable } from "@/components/research-case-table";
import { TrendChart } from "@/components/trend-chart";
import { getLanguageIconKey } from "@/lib/language-icons";
import { formatMonthShort } from "@/lib/month-utils";
import { getTopic, getTopics } from "@/lib/topics";
import {
  formatContributionClass,
  getAiToolLabel,
  getCaseHeadline,
  getResearchCaseById,
  getResearchLabels,
  getResearchSnapshot,
  getResearchCases,
  withResearchCoverage,
} from "@/lib/research-data";

describe("server-rendered charts", () => {
  it("renders trend data without a chart library", () => {
    const trend = renderToStaticMarkup(
      <TrendChart
        data={[
          { month: "2026-02", count: 5 },
          { month: "2026-03", count: 23 },
        ]}
        caseCount={28}
        datedCount={28}
        unknownDateCount={0}
        sourceCutoff="2026-08-10T04:01:13.999999+00:00"
      />,
    );

    expect(trend).toContain("Feb 2026: 5 findings");
    expect(trend).toContain("Mar 2026: 23 findings");
    expect(trend).toContain("Disclosures over time");
    expect(trend).not.toContain("Exact GHSA dates");
    expect(trend).not.toContain("Unavailable");
    expect(trend).not.toContain("recharts");
    expect(trend).not.toContain("min-w-[760px]");
    expect(trend).not.toContain("researched");
  });

  it("shows the share of advisories with an outcome next to each month’s findings", () => {
    const trend = renderToStaticMarkup(
      <TrendChart
        data={withResearchCoverage(
          [
            { month: "2026-02", count: 5 },
            { month: "2026-03", count: 23 },
          ],
          [
            { month: "2026-02", advisories: 1000, researched: 40 },
            { month: "2026-03", advisories: 2000, researched: 360 },
          ],
        )}
        caseCount={28}
        datedCount={28}
        unknownDateCount={0}
        sourceCutoff="2026-08-10T04:01:13.999999+00:00"
      />,
    );

    expect(trend).toContain("Feb 2026: 5 findings, 4% of 1,000 advisories with a recorded outcome");
    expect(trend).toContain("4%–18% of advisories have a recorded outcome");
    expect(trend).toContain("Share of advisories with a recorded outcome");
    expect(trend).toContain("18% of 2,000");
  });
});

describe("homepage hierarchy", () => {
  it("keeps the full table on the case index", () => {
    const html = renderToStaticMarkup(<HomePage />);
    const snapshot = getResearchSnapshot().snapshot;

    expect(html).toContain("Vibe Security Radar");
    expect(html).toContain("See the vulnerable code and fix");
    expect(html).toContain(
      `${snapshot.case_count} published CVEs and GitHub advisories traced to`,
    );
    expect(html).toContain(
      `Browse all ${getResearchCases().length} findings`,
    );
    expect(html).toContain("Star on GitHub");
    expect(html).toContain("Covered advisories");
    expect(html).toContain("Cases with a recorded outcome");
    expect(html).toContain(
      `${formatMonthShort(snapshot.coverage_from!.slice(0, 7))} – ${formatMonthShort(snapshot.coverage_to!.slice(0, 7))}`,
    );
    expect(html).not.toContain("Covered Advisories (2025-05-01");
    expect(html).not.toContain("Research ledger");
    expect(html).not.toContain("completed");
    expect(html).not.toContain("not started");
    expect(html).not.toContain("under analysis");
    expect(html).not.toContain("flawed AI code");
    expect(html).not.toContain(" · PUBLISHED");
    expect(html).toContain("Peak advisory month");
    expect(html).toContain("Most common AI tool");
    expect(html).toContain("Most represented project");
    expect(html).not.toContain("candidate change");
    expect(html).toContain("Media coverage");
    expect(html).toContain("Where the vulnerable code lives");
    expect(html).toContain("Repositories with the most findings");
    expect(html).toContain("How we verify");
    expect(html).toContain("Featured findings");
    expect(html).toContain("/icons/tools/claude_code.svg");
    expect(html).toContain("/icons/tools/github_copilot.svg");
    expect(html).toContain("chatgpt-64.png");
    expect(html).not.toContain("/icons/tools/openai_codex_dark.svg");
    expect(html).toContain("What counts as an AI-contributed vulnerability?");
    expect(html).not.toContain(
      `All ${getResearchCases().length} research cases`,
    );
    expect(html).not.toContain(`All ${getResearchCases().length} findings`);
  });
});

describe("homepage navigation", () => {
  it("links pattern rows to landing pages or the filtered index", () => {
    const html = renderToStaticMarkup(<HomePage />);

    expect(html).toContain('href="/tools/claude"');
    expect(html).toContain('href="/causes/injection"');
    expect(html).toContain('href="/cves?cause=other_ambiguous"');
    expect(html).toContain('href="/cves?language=Python"');
    expect(html).toContain('href="/cves?repository=openclaw%2Fopenclaw"');
  });

  it("lists landing pages in the sitemap", () => {
    const urls = sitemap().map((entry) => entry.url);

    expect(urls).toContain("https://vibesecradar.com/tools/claude/");
    expect(urls).toContain("https://vibesecradar.com/causes/injection/");
    expect(urls).not.toContain(
      "https://vibesecradar.com/causes/other-ambiguous/",
    );
  });

  it("lists every finding in the sitemap on the canonical domain", () => {
    const urls = sitemap().map((entry) => entry.url);

    expect(urls).toContain("https://vibesecradar.com/");
    expect(urls).toContain("https://vibesecradar.com/cves/CVE-2025-4143/");
    const findingUrls = urls.filter(
      (url) => url.includes("/cves/") && !url.endsWith("/cves/"),
    );
    expect(findingUrls).toHaveLength(getResearchCases().length);
  });

  it("exports every finding as CSV with public columns only", async () => {
    const text = await findingsCsv().text();
    const lines = text.trim().split("\n");

    expect(lines[0]).toBe(
      "id,aliases,repository,language,published,ai_tool,ai_role,root_cause,summary,url",
    );
    expect(lines).toHaveLength(getResearchCases().length + 1);
    expect(text).toContain("https://vibesecradar.com/cves/CVE-2025-4143/");
    expect(text).not.toContain("alias-");
  });

  it("publishes an Atom feed of the newest findings", async () => {
    const xml = await findingsFeed().text();

    expect(xml).toContain('<feed xmlns="http://www.w3.org/2005/Atom">');
    expect(xml.match(/<entry>/g)).toHaveLength(50);
    expect(xml).toContain("https://vibesecradar.com/cves/");
  });

  it("describes the catalog as a schema.org Dataset with a CSV download", () => {
    const html = renderToStaticMarkup(<HomePage />);

    expect(html).toContain('"@type":"Dataset"');
    expect(html).toContain("https://vibesecradar.com/data/findings.csv");
  });

  it("labels severity regardless of the source casing", () => {
    expect(renderToStaticMarkup(<SeverityLabel severity="high" />)).toContain(
      ">High<",
    );
    expect(renderToStaticMarkup(<SeverityLabel severity={null} />)).toBe("");
  });

  it("describes a finding with its plain-language headline", async () => {
    const metadata = await generateMetadata({
      params: Promise.resolve({ id: "CVE-2025-4143" }),
    });

    expect(metadata.title).toBe(
      "CVE-2025-4143 in cloudflare/workers-oauth-provider",
    );
    expect(metadata.description).toBe(
      getCaseHeadline(getResearchCaseById("CVE-2025-4143")!),
    );
    expect(metadata.alternates?.canonical).toBe("/cves/CVE-2025-4143");
    expect(metadata.openGraph).not.toHaveProperty("images");
    expect(metadata.twitter).not.toHaveProperty("images");
  });

  it("generates a share image for every finding page", () => {
    expect(imageParams()).toEqual(generateStaticParams());
  });
});

describe("how we verify page", () => {
  it("keeps the public verification page short and scannable", () => {
    const html = renderToStaticMarkup(<AboutPage />);

    expect(html).toContain("How we verify");
    expect(html).toContain("Evidence before attribution");
    expect(html).toContain("Match the advisory");
    expect(html).toContain("Locate the AI-assisted change");
    expect(html).toContain("Prove cause and fix");
    expect(html).toContain("Confirm the release");
    expect(html).toContain(
      `This public index covers ${getResearchCases().length} findings.`,
    );
    expect(html).not.toContain("AI provenance signals");
    expect(html).not.toContain("Stage 6");
    expect(html).not.toContain("details");
  });
});

describe("canonical case evidence", () => {
  it("shows incomplete verification on provisional findings", () => {
    for (const status of ["provisional", "qualified", "confirmed"] as const) {
      const item = getResearchCases().find((item) => item.publication_status === status)!;
      const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
      expect(html.includes("Provisional finding.")).toBe(status === "provisional");
      expect(html.includes("Full causal and release verification remains incomplete.")).toBe(
        status === "provisional",
      );
    }
  });

  it("keeps internal publication status off reader-facing case pages", async () => {
    const allCases = getResearchCases();
    const cases = (["confirmed", "qualified", "provisional"] as const)
      .map((st) => allCases.find((c) => c.publication_status === st)?.case_id)
      .filter((id): id is string => Boolean(id));
    expect(cases.length).toBe(3);

    for (const id of cases) {
      const page = await CveDetailPage({ params: Promise.resolve({ id }) });
      const html = renderToStaticMarkup(page);

      expect(html).not.toContain("AI contribution confirmed");
      expect(html).not.toContain("AI contribution supported, with limits");
      expect(html).not.toContain("AI contribution still under review");
      expect(html).not.toContain("AI-contributed vulnerability");
      expect(html).not.toContain("all seven evidence gates");
    }
  });

  it("searches and filters the full case index", () => {
    const cases = getResearchCases();
    const html = renderToStaticMarkup(
      <ResearchCaseExplorer cases={cases} labels={getResearchLabels()} />,
    );
    const filtered = filterResearchCases(
      cases,
      {
        query: "go-git",
        cause: "path_link",
        contribution: "AI_CODE_FLAWED",
        tool: "Claude",
        language: "Go",
        repository: "go-git/go-git",
        month: "2026-08",
      },
      getResearchLabels(),
    );

    const indexPayload = JSON.stringify(CvesPage());
    expect(indexPayload).not.toContain('"research_status"');
    for (const heavy of ['"mechanism"', '"fix_authorship"', '"gates"', '"code_evidence"']) {
      expect(indexPayload).not.toContain(heavy);
    }
    expect(html).toContain("CVE, GHSA, repository or keyword");
    expect(html).toContain("All root causes");
    expect(html).toContain("All contribution types");
    expect(html).toContain("All tools");
    expect(html).toContain("All languages");
    expect(html).toContain("All repositories");
    expect(html).toContain("All months");
    expect(html).toContain(
      `Page 1 of ${Math.ceil(getResearchCases().length / 20)}`,
    );
    expect(filtered.map((item) => item.case_id)).toEqual([
      "GHSA-HC8V-WWC9-VGXM",
    ]);
  });

  it("renders the complete case table", () => {
    const html = renderToStaticMarkup(
      <ResearchCaseTable
        cases={getResearchCases()}
        labels={getResearchLabels()}
      />,
    );

    expect(html.match(/data-finding="/g)).toHaveLength(
      getResearchCases().length,
    );
    expect(html).toContain(`aria-label="${getResearchCases().length} findings"`);
    expect(html).toContain(
      getCaseHeadline(getResearchCaseById("CVE-2026-71556")!).slice(0, 40),
    );
    expect(html).toContain("CVE-2026-71556");
    expect(html).toContain("/icons/languages/go.svg");
    expect(html).toContain("/icons/tools/claude_code.svg");
  });

  it("keeps every case reachable through identities, facets, and evidence", () => {
    const cases = getResearchCases();
    const search = (query: string) =>
      filterResearchCases(
        cases,
        {
          query,
          cause: "",
          contribution: "",
          tool: "",
          language: "",
          repository: "",
          month: "",
        },
        getResearchLabels(),
      );

    for (const item of cases) {
      expect(search(item.case_id).map(({ case_id }) => case_id)).toContain(
        item.case_id,
      );
      for (const value of item.aliases) {
        expect(search(value).map(({ case_id }) => case_id)).toContain(
          item.case_id,
        );
      }
      for (const value of [
        ...item.candidate_set,
        ...item.carrier_set,
        ...item.minimum_fix_set,
      ]) {
        expect(search(value)).toContain(item);
      }
      expect(
        filterResearchCases(
          cases,
          {
            query: item.repository ?? item.case_id,
            cause: item.cause_category ?? "",
            contribution: item.contribution_class,
            tool: getAiToolLabel(item),
            language: item.repository_metadata.language,
            repository: item.repository!,
            month: item.published_at?.slice(0, 7) ?? "undated",
          },
          getResearchLabels(),
        ),
      ).toContain(item);
    }

    expect(search("kind")).toHaveLength(0);
    const oauth = getResearchCaseById("CVE-2025-4143")!;
    expect(search("callback oauth")).toContain(oauth);
    expect(search("oauth   cloudflare/workers-oauth-provider")).toContain(oauth);
    expect(search("oauth zzz-not-a-term")).toHaveLength(0);
    expect(search("2026-08-07").length).toBeGreaterThan(0);
    expect(
      filterResearchCases(
        cases,
        {
          query: "",
          cause: "",
          contribution: "",
          tool: "",
          language: "",
          repository: "",
          month: "undated",
        },
        getResearchLabels(),
      ).length,
    ).toBe(0);
    expect(formatContributionClass("AI_NEW_SURFACE_CONTRIBUTOR")).toBe(
      "Human flaw exposed by AI",
    );
    expect(formatContributionClass("AI_ROOT_NEW_COMPONENT")).toBe(
      "New vulnerable component",
    );
  });

  it("assigns a non-empty case_id and gates object to every case", () => {
    for (const item of getResearchCases()) {
      expect(item.case_id).toBeTruthy();
      expect(item.gates).toBeTruthy();
      expect(Object.keys(item.gates).length).toBeGreaterThan(0);
    }
  });

  it("shows only the admitted candidate and exact fix for CVE-2026-34218", () => {
    const item = getResearchCaseById("CVE-2026-34218");
    expect(item).not.toBeNull();

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain("How AI contributed");
    expect(html).toContain("Startup ordering drops the merged rules");
    expect(html).toContain("56d617b778");
    expect(html).toContain("-server.applyPolicyToFilter()");
    expect(html).toContain("+server.applyPolicyToFilter()");
    expect(html).not.toContain("AI-assisted vulnerable code");
    expect(html).toContain("Root cause");
    expect(html).toContain("AI-assisted fix: Claude Code");
    expect(html).not.toContain("ddfdacb263");
    expect(html).not.toContain("Verified by");
    expect(html).not.toContain("cand=");
  });

  it("shows the real AI contribution summary, not the generic headline", () => {
    const dump = getResearchCaseById("GHSA-8G7G-HMWM-6RV2");
    expect(dump).not.toBeNull();
    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={dump!} />);
    expect(html).toContain("How AI contributed");
    expect(html).not.toContain("cand=b7b362");
    expect(html).not.toContain("AI introduced the vulnerable behavior.");
    expect(html).toContain((dump!.code_evidence?.summary ?? "").slice(0, 60));
  });

  it("keeps the summary and causal chain together without viewport-sized gaps", async () => {
    const item = getResearchCaseById("CVE-2026-34218");
    expect(item).not.toBeNull();

    const page = await CveDetailPage({
      params: Promise.resolve({ id: "CVE-2026-34218" }),
    });
    const html = renderToStaticMarkup(page);
    const classes = [...html.matchAll(/class="([^"]*)"/g)]
      .map((match) => match[1])
      .join(" ");

    expect(html).toContain(
      "grid items-start gap-8 xl:grid-cols-[minmax(0,1fr)_22rem]",
    );
    expect(html.indexOf("How AI contributed")).toBeLessThan(
      html.indexOf("Root cause"),
    );
    expect(html.indexOf("Root cause")).toBeLessThan(
      html.indexOf("Case facts"),
    );
    expect(classes).not.toMatch(
      /(?:^|\s)(?:[^\s:]+:)*(?:min-h-screen|h-screen|(?:min-)?h-\[(?:[6-9]\d|100)vh\])(?=\s|$)/,
    );
  });

  it("shows audited fix authorship without unknown labels", () => {
    const humanMarked = getResearchCaseById("GHSA-8359-H9FX-J6V9");
    const aiMarked = getResearchCaseById("GHSA-X8HX-RHR2-9RF7");

    expect(humanMarked).not.toBeNull();
    expect(aiMarked).not.toBeNull();
    expect(
      renderToStaticMarkup(<CanonicalCaseEvidence item={humanMarked!} />),
    ).toContain("Fix by Koudai Aono · no AI marker found");
    expect(
      renderToStaticMarkup(<CanonicalCaseEvidence item={aiMarked!} />),
    ).toContain("AI-assisted fix: ChatGPT/Codex · Dotta");
  });

  it("names the AI-assisted change the same way as the fix", () => {
    const html = getResearchCases()
      .map((item) => renderToStaticMarkup(<CanonicalCaseEvidence item={item} />))
      .join("");

    expect(html).toContain("AI-assisted change:");
    expect(html).not.toContain("AI candidate");
    expect(html).not.toMatch(/>AI change</);
  });

  it("explains incomplete remediation without exposing an internal mechanism key", () => {
    const item = getResearchCaseById("GHSA-4FXP-2M36-QV64");
    expect(item).not.toBeNull();

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain("This advisory");
    expect(html).toContain("AI tried to fix this");
    expect(html).toContain("Missed:");
    expect(html).toContain("arbitrary role");
    expect(html).toContain("Fixed again");
    expect(html).toContain("PermissionSaveRequest");
    expect(html).toContain("PermissionSaveController.php");
    expect(html).not.toContain(
      "go-git.worktreeFilesystem.validPath.symlink-follow",
    );
  });

  it("renders the GitPython incomplete-fix chain as original, AI attempt, and later fix", () => {
    const item = getResearchCaseById("GHSA-3RP5-JJMW-4WV2");
    expect(item).not.toBeNull();

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain("Original flaw");
    expect(html).toContain("Earlier advisory");
    expect(html).toContain("CVE-2026-42215");
    expect(html).toContain("This advisory");
    expect(html).toContain("AI tried to fix this");
    expect(html).toContain("Did not reject an unquoted closing bracket");
    expect(html).toContain("Fixed again");
    expect(html).toContain("3fd37230e7");
    expect(html).toContain("54538428f7");
    expect(html).toContain("1ed1b924f4");
  });

  it("renders the mechanism note as plain text, not raw markdown", () => {
    const item = structuredClone(getResearchCaseById("CVE-2025-4143")!);
    Object.assign(item, {
      mechanism:
        "## Root cause\n\nThe `search` parameter reached **Pgsql** with no ESCAPE clause.",
    });

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

    expect(html).toContain(
      "The search parameter reached Pgsql with no ESCAPE clause.",
    );
    expect(html).not.toContain("## Root cause");
    expect(html).not.toContain("`search`");
  });

  it("never presents unresolved original authorship as human", () => {
    const base = getResearchCaseById("GHSA-3RP5-JJMW-4WV2");
    expect(base?.ir_chain).toBeTruthy();

    for (const originalAuthorKind of [null, "UNKNOWN"] as const) {
      const item = {
        ...base!,
        ir_chain: {
          ...base!.ir_chain!,
          original_author_kind: originalAuthorKind,
          original_author_name: "Unverified name",
          original_sha: null,
          unresolved_reason: "History does not include the introducing commit.",
        },
      };
      const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

      expect(html).toContain("Original authorship unresolved");
      expect(html).toContain(
        "Unresolved origin: History does not include the introducing commit.",
      );
      expect(html).not.toContain("Originally written by Unverified name");
      expect(html).not.toContain("Originally written by a human commit");
    }
  });

  it("keeps the route loading state compact and content-shaped", () => {
    const html = renderToStaticMarkup(<Loading />);
    const classes = [...html.matchAll(/class="([^"]*)"/g)]
      .map((match) => match[1])
      .join(" ");

    expect(html).toContain('aria-busy="true"');
    expect(html).toContain("Loading case details");
    expect(html).toContain("xl:grid-cols-[minmax(0,1fr)_22rem]");
    expect(classes).not.toMatch(
      /(?:^|\s)(?:[^\s:]+:)*(?:fixed|inset-0|min-h-screen|h-screen|(?:min-)?h-\[(?:[6-9]\d|100)vh\])(?=\s|$)/,
    );
  });

  it("shows hunk notes even when no anchor text matches the diff", () => {
    const item = structuredClone(
      getResearchCaseById("GHSA-6G6R-Q6GW-W8FG")!,
    );
    const evidence = item.code_evidence!;
    const annotated = (evidence.display_hunks ?? []).filter(
      (hunk) => hunk.annotation,
    );
    expect(annotated.length).toBeGreaterThan(0);
    expect(evidence.required_anchors ?? null).toBeNull();

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);
    const notes = html.match(/aria-label="Key code note"/g) ?? [];

    expect(notes).toHaveLength(annotated.length);
    expect(html).toContain(annotated[0]!.annotation.slice(0, 40));
  });

  it("expands anchored key lines and folds the surrounding diff context", () => {
    const item = structuredClone(
      getResearchCaseById("GHSA-6G6R-Q6GW-W8FG")!,
    );
    Object.assign(item.code_evidence!.display_hunks![0], {
      annotation:
        "The newly added cors_origins filter and both causal mechanisms are visible in this hunk.",
    });
    Object.assign(item.code_evidence!, {
      required_anchors: { candidate: ["cors_origins"] },
    });
    expect(item?.code_evidence?.display_hunks?.length).toBeGreaterThan(0);

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);
    const roleBadges =
      html.match(/>(?:AI-assisted change|Fix|Comparison)<\/span>/g) ?? [];

    expect(roleBadges).toHaveLength(
      item!.code_evidence!.display_hunks!.length,
    );
    expect(html).toContain(
      "newly added cors_origins filter and both causal mechanisms",
    );
    expect(html).toContain('aria-label="Key code note"');
    expect(html).toMatch(/Show \d+ hidden lines/);
    expect(html).not.toContain('<details open=""');
    expect(html).not.toContain("Lines beginning with");
    expect(html).not.toContain("Why this change is shown");
  });

  it("links fix hunks to the verified canonical fix commit", () => {
    const item = getResearchCaseById("GHSA-QF5V-M7P4-95RP");
    const canonicalFix = "2569b42bfadbcb7d78b55a00a60f77937e522699";
    expect(item?.code_evidence?.fix_url).toContain(canonicalFix);
    expect(item?.minimum_fix_set).toContain(canonicalFix);

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain(
      `href="https://github.com/fission/fission/blob/${canonicalFix}/pkg/executor/util/merge.go"`,
    );
    expect(html).toContain("source fission/fission@2569b42bfa");
    expect(html).toContain(
      `href="https://github.com/fission/fission/commit/${canonicalFix}"`,
    );
  });

  it("links diff hunks to the repository named by the evidence URLs", () => {
    const item = getResearchCaseById("GHSA-877V-W3F5-3PCQ");
    expect(item?.repository).toBe("openclaw/openclaw");

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain(
      'href="https://github.com/m1heng/clawdbot-feishu/blob/4286755f26bcfdd5c704cc4eb0cabfdc1b314e68/src/bot.ts"',
    );
    expect(html).toContain("source m1heng/clawdbot-feishu@4286755f26");
    expect(html).toContain(
      'href="https://github.com/openclaw/openclaw/blob/f45e5a6569aab1d58cc6de25b19f1dc4c8779b85/extensions/feishu/src/bot.ts"',
    );
    expect(html).toContain("source openclaw/openclaw@f45e5a6569");
  });

  it("uses role-specific repositories in the cause and fix cards", () => {
    const item = getResearchCaseById("GHSA-VJ3G-5PX3-GR46");
    const candidate = "a604df8c83d179a6e9fc07987ebef610faaf4991";
    const fix = "c821099157a9767d4df208c6b12f214946507871";
    expect(item?.repository).toBe("openclaw/openclaw");

    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item!} />);

    expect(html).toContain(
      `href="https://github.com/m1heng/clawdbot-feishu/blob/${candidate}/src/media.ts"`,
    );
    expect(html).toContain(
      `href="https://github.com/openclaw/openclaw/blob/${fix}/extensions/feishu/src/media.ts"`,
    );

    const fetchedContext = getResearchCaseById("GHSA-877V-W3F5-3PCQ");
    const fetchedContextHtml = renderToStaticMarkup(
      <CanonicalCaseEvidence item={fetchedContext!} />,
    );
    expect(fetchedContextHtml).toContain(
      'href="https://github.com/m1heng/clawdbot-feishu/commit/4286755f26bcfdd5c704cc4eb0cabfdc1b314e68"',
    );
    expect(fetchedContextHtml).toContain(
      'href="https://github.com/openclaw/openclaw/commit/8a607d7553339fffa97870668c482734db1b2d68"',
    );
  });

  it("offers a correction issue and a citation for every finding", () => {
    const item = getResearchCaseById("CVE-2025-4143")!;
    const html = renderToStaticMarkup(<CanonicalCaseEvidence item={item} />);

    expect(html).toContain("Suggest a correction");
    expect(html).toContain("issues/new?title=Correction%3A+CVE-2025-4143");
    expect(html).toContain(
      "Vibe Security Radar, &quot;CVE-2025-4143 in cloudflare/workers-oauth-provider,&quot; Georgia Tech SSLab, https://vibesecradar.com/cves/CVE-2025-4143/",
    );
  });

  it("shows release facts in the case facts card without not-recorded rows", () => {
    const withRelease = getResearchCaseById("GHSA-3RP5-JJMW-4WV2");
    const withoutRelease = getResearchCaseById("GHSA-C7RR-QHWX-6Q49");
    expect(withRelease?.vulnerable_release).toBeTruthy();
    expect(withoutRelease?.vulnerable_release).toBeNull();

    expect(
      renderToStaticMarkup(<CanonicalCaseEvidence item={withRelease!} />),
    ).toContain("Vulnerable release");
    expect(
      renderToStaticMarkup(<CanonicalCaseEvidence item={withoutRelease!} />),
    ).not.toContain("Not recorded");
  });
});

describe("topic landing pages", () => {
  it("renders the latest findings for an AI tool with crawlable links", async () => {
    const topic = getTopic("tool", "claude")!;
    const html = renderToStaticMarkup(
      await ToolPage({ params: Promise.resolve({ slug: "claude" }) }),
    );

    expect(html).toContain("Vulnerabilities in code written with Claude");
    expect(html).toContain(`Latest 50 of ${topic.cases.length} findings`);
    expect(html.match(/data-finding=/g)).toHaveLength(50);
    expect(html).toContain('href="/cves?tool=Claude"');
    expect(html).toContain('href="/cves?tool=Claude&amp;cause=injection"');
    expect(html).toContain('"@type":"BreadcrumbList"');
  });

  it("only pages root causes and tools with enough findings", () => {
    expect(getTopics("cause").map((topic) => topic.slug)).not.toContain(
      "other-ambiguous",
    );
    for (const kind of ["tool", "cause"] as const) {
      for (const topic of getTopics(kind)) {
        expect(topic.cases.length).toBeGreaterThanOrEqual(5);
      }
    }
    expect(causeParams().map((entry) => entry.slug)).toContain("injection");
  });

  it("gives each landing page its own title, description and canonical", async () => {
    const meta = await causeMetadata({
      params: Promise.resolve({ slug: "injection" }),
    });

    expect(meta.title).toBe("Injection & unsafe execution in AI-generated code");
    expect(meta.description).toMatch(
      new RegExp(
        `^${getTopic("cause", "injection")!.cases.length} published CVEs and GitHub advisories where AI-generated code caused injection & unsafe execution flaws`,
      ),
    );
    expect(meta.alternates?.canonical).toBe("/causes/injection");
    expect(meta.openGraph?.title).toBe(meta.title);
  });
});

describe("structured data", () => {
  it("adds a breadcrumb trail to finding pages", async () => {
    const html = renderToStaticMarkup(
      await CveDetailPage({ params: Promise.resolve({ id: "CVE-2025-4143" }) }),
    );
    const [json] = [
      ...html.matchAll(
        /<script type="application\/ld\+json">(.*?)<\/script>/g,
      ),
    ].map((match) => JSON.parse(match[1]));

    expect(json["@type"]).toBe("BreadcrumbList");
    expect(json.itemListElement.at(-1).item).toBe(
      "https://vibesecradar.com/cves/CVE-2025-4143/",
    );
  });

  it("escapes markup inside JSON-LD", () => {
    const html = renderToStaticMarkup(
      <JsonLd data={{ name: "</script><b>x</b>" }} />,
    );

    expect(html).not.toContain("</script><b>");
    expect(html).toContain("\\u003c/script>");
  });

  it("gives index pages their own social title", () => {
    expect(cvesMetadata.openGraph?.title).toBe("Findings");
    expect(cvesMetadata.openGraph?.url).toBe("/cves");
  });
});

describe("chart icon contracts", () => {
  it("uses the official ChatGPT app icon", () => {
    const icon = readFileSync("public/icons/tools/chatgpt.png");
    expect(createHash("sha256").update(icon).digest("hex")).toBe(
      "e799e2fa0d4149a2ec28fc595c8bfb4990bcbb478649791b42acff7cde6e805e",
    );
    const small = readFileSync("public/icons/tools/chatgpt-64.png");
    expect(small.readUInt32BE(16)).toBe(64);
    expect(small.readUInt32BE(20)).toBe(64);
  });

  it("skips unavailable language assets", () => {
    expect(getLanguageIconKey("TypeScript")).toBe("typescript");
    expect(getLanguageIconKey("GitHub Actions")).toBeNull();
  });

  it("preserves non-square tool icon aspect ratios", () => {
    expect(getIconDimensions("github_copilot", 18)).toEqual({
      width: 18,
      height: 15,
    });
    expect(getIconDimensions("cursor", 18)).toEqual({
      width: 18,
      height: 21,
    });
  });
});

describe("global error page", () => {
  it("uses a stable user-safe message", () => {
    const html = renderToStaticMarkup(
      <ErrorPage
        error={new Error("database credential: secret")}
        reset={() => undefined}
      />,
    );

    expect(html).toContain(
      "An unexpected error occurred while rendering this page.",
    );
    expect(html).not.toContain("database credential");
  });
});

describe("filter and formatting invariants", () => {
  it("partitions all published cases across severity filter options regardless of casing", () => {
    const cases = getResearchCases();
    const labels = getResearchLabels();
    const empty = {
      query: "",
      cause: "",
      contribution: "",
      tool: "",
      language: "",
      repository: "",
      month: "",
      severity: "",
    };
    const total = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "none"].reduce(
      (sum, severity) =>
        sum + filterResearchCases(cases, { ...empty, severity }, labels).length,
      0,
    );
    expect(total).toBe(cases.length);
  });

  it("matches null cause_category under other_ambiguous filter", () => {
    const labels = getResearchLabels();
    const sample = { ...getResearchCases()[0], cause_category: null };
    const matched = filterResearchCases(
      [sample],
      {
        query: "",
        cause: "other_ambiguous",
        contribution: "",
        tool: "",
        language: "",
        repository: "",
        month: "",
        severity: "",
      },
      labels,
    );
    expect(matched).toHaveLength(1);
  });

  it("renders concise readable headlines, distinct root-cause vs fix cards, and clean related findings", async () => {
    for (const item of getResearchCases()) {
      const headline = getCaseHeadline(item);
      expect(headline.length, item.case_id).toBeGreaterThanOrEqual(30);
      expect(headline.length, item.case_id).toBeLessThanOrEqual(115);
      expect(headline, item.case_id).not.toContain("`");
      expect(headline, item.case_id).not.toMatch(/^In\s+[A-Za-z0-9_./-]+\.[a-z]{1,4}\b/);
    }

    const page = await CveDetailPage({
      params: Promise.resolve({ id: "CVE-2026-157626" }),
    });
    const html = renderToStaticMarkup(page);
    expect(html).toContain(
      "Marvell GPIO resume restores interrupt masks outside spinlock</h1>",
    );
    expect(html).toContain(
      "Interrupt mask registers restored outside spinlock</h2>",
    );
    expect(html).not.toContain("Enforced security boundary");
    expect(html).not.toContain("line-clamp-2 font-semibold leading-6 [overflow-wrap:anywhere]");
    expect(html).toContain("More findings in torvalds/linux");
    expect(html).toContain(
      "XFRM transmit pulls IP headers before checking ethertype on raw AF_XDP frames",
    );
    expect(html).not.toContain("In `drivers/");
  });
});
