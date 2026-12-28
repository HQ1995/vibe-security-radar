import type { ReactNode } from "react";
import Link from "next/link";
import { ArrowRight, ChevronDown, ExternalLink } from "lucide-react";

import { stripMarkdown } from "@/lib/markdown-utils";
import { formatPublished } from "@/lib/commit-utils";
import { ToolIcon } from "@/components/tool-icon";
import { CopyButton } from "@/components/copy-button";
import { SITE_URL } from "@/lib/constants";
import { SeverityLabel } from "@/components/severity-label";
import { severityLevel } from "@/lib/research-format";
import {
  formatCaseLabel,
  formatContributionClass,
  getAiFamilyIconKey,
  getAiToolLabel,
  getCauseCategoryLabel,
  preferredCaseId,
  type ResearchCase,
  type ResearchCodeHunk,
  type ResearchRelease,
} from "@/lib/research-data";
import { topicHref } from "@/lib/topics";

function TopicLink({
  href,
  children,
}: {
  readonly href: string | null;
  readonly children: ReactNode;
}) {
  return href ? (
    <Link href={href} className="text-primary hover:underline">
      {children}
    </Link>
  ) : (
    children
  );
}

function shortSha(value: string): string {
  return value.slice(0, 10);
}

function displayFiles(item: ResearchCase, role: string): string[] {
  return (item.code_evidence?.display_hunks ?? [])
    .filter((hunk) => hunk.role === role)
    .map((hunk) => hunk.file);
}

function commitUrl(repository: string | null, sha: string): string | null {
  return repository ? `https://github.com/${repository}/commit/${sha}` : null;
}

export function commitSource(
  value: string | null | undefined,
  fallbackRepository: string | null,
  fallbackSha: string,
) {
  const match = value?.match(
    /^https?:\/\/github\.com\/([^/]+\/[^/]+)\/commit\/([0-9a-f]{7,40})(?:$|[/?#])/i,
  );
  return {
    repository: match?.[1] ?? fallbackRepository,
    sha: match?.[2] ?? fallbackSha,
  };
}

function releaseLabel(release: ResearchRelease | null): string {
  if (!release) return "Not recorded";
  return (
    release.tag ??
    release.version ??
    release.sha?.slice(0, 10) ??
    release.kind ??
    "Recorded in the evidence bundle"
  );
}

function contributionHeadline(value: string): string {
  return (
    {
      AI_DIRECT_ROOT:
        "AI introduced the vulnerable behavior.",
      AI_CAUSAL_CONTRIBUTOR:
        "The flaw was human-written; an AI-assisted change weakened a protection against it.",
      AI_INCOMPLETE_REMEDIATION:
        "AI tried to fix the flaw, but the patch was incomplete.",
      AI_NEW_SURFACE_CONTRIBUTOR:
        "The flaw was human-written; an AI-assisted change made it exploitable.",
      AI_CODE_FLAWED:
        "The flaw was human-written; an AI-assisted change contributed to it.",
    }[value] ?? "AI contributed to this vulnerability."
  );
}

type DiffRole = "AI-assisted change" | "Fix" | "Comparison";

function advisoryBlurb(item: ResearchCase): string | null {
  const blurb = advisoryDescription(item);
  if (!blurb) return null;
  return blurb;
}

function advisoryDescription(item: ResearchCase): string | null {
  return stripMarkdown(item.description) || null;
}

function publicMechanism(item: ResearchCase): string | null {
  return stripMarkdown(item.mechanism) || null;
}

function findingSummary(item: ResearchCase): string | null {
  return item.code_evidence?.summary || advisoryBlurb(item);
}

function missingCheck(item: ResearchCase): string | null {
  return (
    item.ir_chain?.attempted_remediation?.missed?.replace(/\.$/, "") ||
    item.ir_chain?.residual_bypass?.replace(/\.$/, "") ||
    null
  );
}

function whatWentWrong(item: ResearchCase): string {
  return (
    findingSummary(item) ?? contributionHeadline(item.contribution_class)
  );
}

export function cardStepTitle(
  step: { readonly title: string } | undefined,
  fallback: string,
): string {
  const generic = new Set([
    "AI-assisted change",
    "AI change",
    "AI fix",
    "Fix",
    "Root cause",
  ]);
  if (step?.title && !generic.has(step.title.trim())) return step.title;
  return fallback;
}

function whatClosedIt(item: ResearchCase): string | null {
  return item.ir_chain?.final_closure?.closed?.replace(/\.$/, "") || null;
}

function rootCauseTitle(item: ResearchCase): string {
  const category = getCauseCategoryLabel(item.cause_category);
  return (
    {
      AI_DIRECT_ROOT: `${category} introduced`,
      AI_CAUSAL_CONTRIBUTOR: `${category} protection weakened`,
      AI_NEW_SURFACE_CONTRIBUTOR: `${category} path exposed`,
      AI_INCOMPLETE_REMEDIATION: `${category} bypass remained`,
    }[item.contribution_class] ?? category
  );
}

export function fixAuthorship(item: ResearchCase): string {
  const record = item.fix_authorship;
  if (!record) return "Fix authorship not yet analyzed";
  const authors = [...new Set(record.fixes.map((fix) => fix.author.name))].join(", ");
  const families = record.families
    .map(
      (family) =>
        ({
          aether: "Aether AI",
          claude: "Claude Code",
          claude_code: "Claude Code",
          cursor: "Cursor",
          google_jules: "Google Jules",
          github_copilot: "GitHub Copilot",
          copilot: "GitHub Copilot",
          openai_codex: "ChatGPT/Codex",
          openai_gpt_codex: "ChatGPT/Codex",
        })[family] ?? family,
    )
    .join(" + ");
  if (record.classification === "ai_assisted") {
    return families
      ? `AI-assisted fix: ${families} · ${authors}`
      : `AI-assisted fix: ${authors}`;
  }
  if (record.classification === "mixed") {
    return `Mixed fix set: ${families} + unmarked commit · ${authors}`;
  }
  return `Fix by ${authors} · no AI marker found`;
}

function CommitLink({
  repository,
  sha,
}: {
  readonly repository: string | null;
  readonly sha: string;
}) {
  const href = commitUrl(repository, sha);
  if (!href) return <span className="font-mono">{shortSha(sha)}</span>;
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex min-w-0 items-center gap-1 font-mono text-primary hover:underline"
    >
      {shortSha(sha)}
      <ExternalLink className="h-3 w-3" />
    </a>
  );
}

function FileLink({
  repository,
  sha,
  file,
}: {
  readonly repository: string | null;
  readonly sha: string;
  readonly file: string;
}) {
  if (!file) return <span className="font-mono">File path unavailable</span>;
  if (!repository || !sha) return <span className="font-mono">{file}</span>;
  return (
    <a
      href={`https://github.com/${repository}/blob/${sha}/${file}`}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex min-w-0 max-w-full items-center gap-1 break-all font-mono text-primary hover:underline"
    >
      {file}
      <ExternalLink className="h-3 w-3" />
    </a>
  );
}

function SourceLink({
  repository,
  sha,
}: {
  readonly repository: string | null;
  readonly sha: string;
}) {
  const href = commitUrl(repository, sha);
  const label = repository && sha ? `${repository}@${shortSha(sha)}` : "unresolved";
  if (!href) {
    return <span className="font-mono text-muted-foreground">source {label}</span>;
  }
  return (
    <a
      href={href}
      target="_blank"
      rel="noopener noreferrer"
      aria-label={`Source commit ${repository} ${sha}`}
      className="inline-flex shrink-0 items-center gap-1 font-mono text-muted-foreground hover:text-primary hover:underline"
    >
      source {label}
      <ExternalLink className="h-3 w-3" />
    </a>
  );
}

function CauseFixCard({
  tone,
  kicker,
  title,
  detail,
  missed,
  repository,
  shas,
  sources,
  files,
  authorship,
  badge,
  muted,
}: {
  readonly tone: "bad" | "warn" | "good";
  readonly kicker: string;
  readonly title: string;
  readonly detail: string;
  readonly missed?: string | null;
  readonly repository: string | null;
  readonly shas: readonly string[];
  readonly sources?: ResearchCase["candidate_sources"];
  readonly files: readonly string[];
  readonly authorship: string;
  readonly badge?: string;
  readonly muted?: boolean;
}) {
  const toneClass = {
    bad: {
      border: "border-t-destructive",
      kicker: "text-destructive",
    },
    warn: {
      border: "border-t-amber-600",
      kicker: "text-amber-800 dark:text-amber-300",
    },
    good: {
      border: "border-t-emerald-600",
      kicker: "text-emerald-700 dark:text-emerald-400",
    },
  }[tone];
  return (
    <article
      className={`min-w-0 border-t-2 pt-4 ${toneClass.border}`}
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p
          className={`text-xs font-semibold ${toneClass.kicker}`}
        >
          {kicker}
        </p>
        {badge ? (
          <span
            className={`text-xs ${muted ? "text-muted-foreground" : "font-medium text-primary"}`}
          >
            {badge}
          </span>
        ) : null}
      </div>
      <h2 className="mt-2 text-lg font-semibold leading-7">{title}</h2>
      <p className="mt-2 text-sm leading-6 text-muted-foreground">{detail}</p>
      {missed ? (
        <p className="mt-3 text-sm font-medium leading-6 text-amber-900 dark:text-amber-300">
          Missed: {missed}
        </p>
      ) : null}
      <div className="mt-5 space-y-2 border-t border-border pt-4 text-xs">
        <p className="text-muted-foreground">{authorship}</p>
        <div className="flex flex-wrap gap-x-3 gap-y-1">
          {shas.map((sha) => (
            <CommitLink
              key={sha}
              repository={
                sources?.find((source) => source.sha === sha)?.repository ??
                repository
              }
              sha={sha}
            />
          ))}
        </div>
        {files.length ? (
          <div className="flex flex-wrap gap-x-3 gap-y-1">
            {[...new Set(files)].map((file) => (
              <FileLink
                key={file}
                repository={
                  sources?.find((source) => source.sha === shas[0])?.repository ??
                  repository
                }
                sha={shas[0]}
                file={file}
              />
            ))}
          </div>
        ) : null}
      </div>
    </article>
  );
}

function AdvisoryDisclosure({
  text,
  className,
}: {
  readonly text: string;
  readonly className?: string;
}) {
  return (
    <details className={`group/advisory ${className ?? ""}`}>
      <summary className="-mx-1 inline-flex cursor-pointer select-none items-center gap-1 rounded px-1 text-sm font-medium text-primary transition-colors hover:bg-primary/5 [&::-webkit-details-marker]:hidden">
        <span className="group-open/advisory:hidden">Show full advisory description</span>
        <span className="hidden group-open/advisory:inline">Hide advisory description</span>
        <ChevronDown className="h-3.5 w-3.5 transition-transform group-open/advisory:rotate-180" />
      </summary>
      <p className="mt-2 max-w-3xl whitespace-pre-line text-sm leading-6 text-muted-foreground group-open/advisory:mt-3">
        {text}
      </p>
    </details>
  );
}

function MechanismDisclosure({
  item,
  summaryText,
  className,
}: {
  readonly item: ResearchCase;
  readonly summaryText?: string;
  readonly className?: string;
}) {
  const text = publicMechanism(item);
  const blurb = advisoryBlurb(item);
  const cleanText = text ? stripMarkdown(text).trim() : "";
  if (
    !cleanText ||
    (blurb && cleanText === blurb.trim()) ||
    (summaryText && cleanText === summaryText.trim())
  ) {
    return null;
  }
  return (
    <details className={`group/mech ${className ?? ""}`}>
      <summary className="-mx-1 inline-flex cursor-pointer select-none items-center gap-1 rounded px-1 text-sm font-medium text-primary transition-colors hover:bg-primary/5 [&::-webkit-details-marker]:hidden">
        <span className="group-open/mech:hidden">What actually happened</span>
        <span className="hidden group-open/mech:inline">Hide details</span>
        <ChevronDown className="h-3.5 w-3.5 transition-transform group-open/mech:rotate-180" />
      </summary>
      <p className="mt-2 max-w-3xl whitespace-pre-line text-sm leading-6 text-muted-foreground">
        {text}
      </p>
    </details>
  );
}

function CaseFactsCard({ item }: { readonly item: ResearchCase }) {
  const publicId = preferredCaseId(item);
  const citation = `Vibe Security Radar, "${publicId}${item.repository ? ` in ${item.repository}` : ""}," Georgia Tech SSLab, ${SITE_URL}/cves/${publicId}/`;
  const identities = [item.case_id, ...item.aliases];
  const cveId = identities.find((value) => /^CVE-/i.test(value));
  const ghsaId = identities.find((value) => /^GHSA-/i.test(value));
  const facts: { label: string; value: ReactNode }[] = [
    ...(cveId
      ? [
          {
            label: "CVE ID",
            value: (
              <span className="inline-flex items-center gap-1">
                <span className="font-mono">{cveId}</span>
                <CopyButton value={cveId} label="CVE ID" />
              </span>
            ),
          },
        ]
      : []),
    ...(ghsaId
      ? [
          {
            label: "GHSA ID",
            value: (
              <span className="inline-flex items-center gap-1">
                <span className="font-mono">{ghsaId}</span>
                <CopyButton value={ghsaId} label="GHSA ID" />
              </span>
            ),
          },
        ]
      : []),
    {
      label: "Published",
      value: item.published_at ? formatPublished(item.published_at) : "Unavailable",
    },
    {
      label: "Severity",
      value: severityLevel(item.severity) ? (
        <SeverityLabel severity={item.severity} />
      ) : (
        "Not scored"
      ),
    },
    {
      label: "Language",
      value: item.repository_metadata.language || "Unknown",
    },
    {
      label: "AI tool",
      value: (
        <TopicLink
          href={
            item.ai_provenance.coverage === "complete"
              ? topicHref("tool", item.ai_provenance.family)
              : null
          }
        >
          <span className="inline-flex items-center gap-1.5">
            <ToolIcon tool={getAiFamilyIconKey(item.ai_provenance.family)} size={16} />
            {getAiToolLabel(item)}
          </span>
        </TopicLink>
      ),
    },
    {
      label: "AI role",
      value: formatContributionClass(item.contribution_class),
    },
    {
      label: "Root cause",
      value: (
        <TopicLink href={topicHref("cause", item.cause_category)}>
          {getCauseCategoryLabel(item.cause_category)}
        </TopicLink>
      ),
    },
    ...(item.vulnerable_release
      ? [
          {
            label: "Vulnerable release",
            value: (
              <span className="font-mono">
                {releaseLabel(item.vulnerable_release)}
              </span>
            ),
          },
        ]
      : []),
    ...(item.fixed_release
      ? [
          {
            label: "Fixed release",
            value: (
              <span className="font-mono">{releaseLabel(item.fixed_release)}</span>
            ),
          },
        ]
      : []),
  ];
  return (
    <div className="h-fit border-t border-border pt-4 text-sm xl:sticky xl:top-20 xl:border-l xl:border-t-0 xl:pl-8 xl:pt-0">
      <p className="text-sm font-semibold">Case facts</p>
      <dl className="mt-4 space-y-3.5">
        {facts.map(({ label, value }) => (
          <div key={label} className="flex min-w-0 items-baseline justify-between gap-4">
            <dt className="shrink-0 text-muted-foreground">
              {label}
            </dt>
            <dd className="min-w-0 break-words text-right">{value}</dd>
          </div>
        ))}
      </dl>
      {item.cwes.length ? (
        <div className="mt-4 flex flex-wrap gap-1.5 border-t border-border pt-4">
          {item.cwes.map((cwe) => (
            <a
              key={cwe}
              href={`https://cwe.mitre.org/data/definitions/${cwe.replace(/^CWE-/, "")}.html`}
              target="_blank"
              rel="noopener noreferrer"
              className="font-mono text-xs text-primary hover:underline"
            >
              {cwe}
            </a>
          ))}
        </div>
      ) : null}
      <div className="mt-4 space-y-2 border-t border-border pt-4">
        {item.advisory_url ? (
          <a
            href={item.advisory_url}
            target="_blank"
            rel="noopener noreferrer"
            className="flex items-center gap-1 text-primary hover:underline"
          >
            Advisory source <ExternalLink className="h-3 w-3" />
          </a>
        ) : null}
        <a
          href={`https://github.com/HQ1995/vibe-security-radar/issues/new?${new URLSearchParams({
            title: `Correction: ${publicId}`,
            body: `Finding: ${SITE_URL}/cves/${publicId}/\n\nWhat should change, and the advisory, commit or release evidence for it:\n`,
          })}`}
          target="_blank"
          rel="noopener noreferrer"
          className="flex items-center gap-1 text-primary hover:underline"
        >
          Suggest a correction <ExternalLink className="h-3 w-3" />
        </a>
      </div>
      <div className="mt-4 border-t border-border pt-4">
        <div className="flex items-center justify-between gap-2">
          <p className="font-medium">Cite this finding</p>
          <CopyButton value={citation} label="citation" />
        </div>
        <p className="mt-2 text-xs leading-5 text-muted-foreground [overflow-wrap:anywhere]">
          {citation}
        </p>
      </div>
    </div>
  );
}

function ChainArrow({ vertical = false }: { readonly vertical?: boolean }) {
  return (
    <div className="flex items-center justify-center" aria-hidden="true">
      <ArrowRight
        className={`h-5 w-5 rotate-90 text-muted-foreground ${vertical ? "" : "sm:rotate-0"}`}
      />
    </div>
  );
}

function introducedBy(chain: NonNullable<ResearchCase["ir_chain"]>): string {
  if (chain.original_author_kind === "AI") {
    return `Originally written by AI${chain.original_author_name ? ` (${chain.original_author_name})` : ""}`;
  }
  if (chain.original_author_kind === "HUMAN") {
    return `Originally written by ${chain.original_author_name ?? "a human commit"}`;
  }
  return "Original authorship unresolved";
}

function caseIdentities(item: ResearchCase): Set<string> {
  return new Set(
    [item.case_id, ...item.aliases]
      .filter((value): value is string => Boolean(value))
      .map((value) => value.toUpperCase()),
  );
}

function earlierAdvisoryId(item: ResearchCase): string | null {
  const current = caseIdentities(item);
  const original = item.ir_chain?.original_advisory_ids ?? [];
  return (
    original.find((id) => !current.has(id.toUpperCase())) ?? null
  );
}

function ThisAdvisoryFrame({
  label,
  children,
}: {
  readonly label: string;
  readonly children: ReactNode;
}) {
  return (
    <div className="border-l-2 border-primary pl-4 sm:pl-6">
      <p className="mb-4 flex flex-wrap items-baseline gap-2 text-sm">
        <span className="font-semibold text-primary">This advisory</span>
        <span className="font-mono text-xs text-muted-foreground">{label}</span>
      </p>
      {children}
    </div>
  );
}

function IncompleteRemediationFlow({
  item,
  displayId,
}: {
  readonly item: ResearchCase;
  readonly displayId: string;
}) {
  const chain = item.ir_chain;
  if (!chain) return null;
  const attempt = chain.attempted_remediation;
  const closure = chain.final_closure;
  const attemptShas = attempt?.candidate_shas?.length
    ? attempt.candidate_shas
    : item.candidate_set;
  const closureShas = closure?.minimum_fix_shas?.length
    ? closure.minimum_fix_shas
    : item.minimum_fix_set;
  const hasClosure = closureShas.length > 0;
  const attemptCoversOriginal = Boolean(
    chain.original_sha &&
      attemptShas.some(
        (sha) =>
          sha.startsWith(chain.original_sha!.slice(0, 12)) ||
          chain.original_sha!.startsWith(sha.slice(0, 12)),
      ),
  );
  const originalDistinct = Boolean(
    (chain.original_mechanism || chain.original_sha || chain.unresolved_reason) &&
      !attemptCoversOriginal,
  );
  const earlierId = originalDistinct ? earlierAdvisoryId(item) : null;

  const attemptCard = (
    <CauseFixCard
      tone="warn"
      kicker="AI tried to fix this"
      title={attempt?.changed ?? "An AI patch touched the vulnerable path."}
      detail="The AI-assisted change was a real security patch, but it left the same advisory reachable."
      missed={attempt?.missed ?? chain.residual_bypass}
      repository={item.repository}
      shas={attemptShas}
      files={displayFiles(item, "candidate")}
      authorship={`Incomplete AI-assisted fix · ${getAiToolLabel(item)}`}
    />
  );
  const closureCard = (
    <CauseFixCard
      tone={hasClosure ? "good" : "warn"}
      kicker={hasClosure ? "Fixed again" : "Fix status"}
      title={
        hasClosure
          ? (closure?.closed ?? "A later commit closed the remaining case.")
          : "No public closure identified"
      }
      detail={
        hasClosure
          ? "This is the patch that actually stops the same attack path."
          : "No minimum fix commit has been established for the remaining path."
      }
      repository={item.repository}
      shas={closureShas}
      files={displayFiles(item, "fix")}
      authorship={hasClosure ? fixAuthorship(item) : "Fix status unresolved"}
    />
  );
  const thisAdvisoryPair = (
    <ThisAdvisoryFrame label={formatCaseLabel(item, displayId)}>
      <div className="grid items-stretch gap-3 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]">
        {attemptCard}
        <ChainArrow />
        {closureCard}
      </div>
    </ThisAdvisoryFrame>
  );

  if (!originalDistinct) {
    return (
      <div className="space-y-3">
        <p className="text-sm text-muted-foreground">
          The highlighted steps are this advisory: the incomplete AI patch and
          the later commit that closed it.
        </p>
        {thisAdvisoryPair}
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <p className="text-sm text-muted-foreground">
        Only the highlighted steps are this advisory. The first step is the
        earlier flaw the AI tried, and failed, to close.
      </p>
      <div className="grid gap-3">
        <CauseFixCard
          tone="bad"
          kicker="Original flaw"
          title={
            chain.original_mechanism ??
            "The vulnerable behavior already existed."
          }
          detail={
            `${
              chain.original_sink
                ? `Sink: ${chain.original_sink}`
                : "Prior context, not this advisory."
            }${
              !chain.original_sha && chain.unresolved_reason
                ? ` Unresolved origin: ${chain.unresolved_reason}`
                : ""
            }`
          }
          repository={item.repository}
          shas={chain.original_sha ? [chain.original_sha] : []}
          files={[]}
          authorship={introducedBy(chain)}
          badge={earlierId ? `Earlier advisory · ${earlierId}` : "Earlier flaw"}
          muted
        />
        <ChainArrow vertical />
        {thisAdvisoryPair}
      </div>
    </div>
  );
}
function DiffHunk({
  hunk,
  repository,
  sha,
  label,
  annotation,
  anchors,
}: {
  readonly hunk: ResearchCodeHunk;
  readonly repository: string | null;
  readonly sha: string;
  readonly label: DiffRole;
  readonly annotation: string | null;
  readonly anchors: readonly string[];
}) {
  const lines = hunk.code.replace(/\n$/, "").split("\n");
  const added = lines.filter(
    (line) => line.startsWith("+") && !line.startsWith("+++"),
  ).length;
  const removed = lines.filter(
    (line) => line.startsWith("-") && !line.startsWith("---"),
  ).length;
  const anchorLines = lines.flatMap((line, index) =>
    anchors.some((anchor) => line.toLowerCase().includes(anchor.toLowerCase()))
      ? [index]
      : [],
  );
  const keyLines = anchorLines.length
    ? anchorLines
    : [
        lines.findIndex(
          (line) => /^[+-]/.test(line) && !/^[+-]{3}/.test(line),
        ),
      ].filter((index) => index >= 0);
  const keyed = Boolean(annotation && keyLines.length);
  const ranges = [...new Set([0, ...keyLines])]
    .sort((left, right) => left - right)
    .map((index) => [Math.max(0, index - 3), Math.min(lines.length, index + 4)] as const)
    .reduce<Array<[number, number]>>((merged, [start, end]) => {
      const previous = merged.at(-1);
      if (previous && start <= previous[1]) previous[1] = Math.max(previous[1], end);
      else merged.push([start, end]);
      return merged;
    }, []);
  const segments = ranges.reduce<Array<{ end: number; key: boolean; start: number }>>(
    (result, [start, end], index) => {
      const previousEnd = index ? ranges[index - 1][1] : 0;
      if (previousEnd < start) result.push({ start: previousEnd, end: start, key: false });
      result.push({ start, end, key: true });
      if (index === ranges.length - 1 && end < lines.length) {
        result.push({ start: end, end: lines.length, key: false });
      }
      return result;
    },
    [],
  );
  const renderLines = (start = 0, end = lines.length) => (
    <code>
      {lines.slice(start, end).map((line, offset) => (
        <span
          key={`${start + offset}-${line}`}
          className={`block min-w-max px-4 ${
            line.startsWith("+")
              ? "bg-emerald-50 text-emerald-900 dark:bg-emerald-500/[0.12] dark:text-emerald-200"
              : line.startsWith("-")
                ? "bg-red-50 text-red-900 dark:bg-red-500/[0.12] dark:text-red-200"
                : line.startsWith("@@")
                  ? "text-primary"
                  : ""
          }`}
        >
          {line || " "}
        </span>
      ))}
    </code>
  );
  const header = (
    <span className="flex items-center justify-between gap-3 px-4 py-2.5">
      <span className="flex min-w-0 flex-wrap items-center gap-2 text-[11px]">
        <span className="shrink-0 rounded bg-muted px-1.5 py-0.5 text-[11px] font-medium text-muted-foreground">
          {label}
        </span>
        <FileLink repository={repository} sha={sha} file={hunk.file} />
        <SourceLink repository={repository} sha={sha} />
      </span>
      <span className="flex shrink-0 items-center gap-2 font-mono text-[10px] tabular-nums">
        <span className="text-emerald-700 dark:text-emerald-400">+{added}</span>
        <span className="text-red-700 dark:text-red-400">−{removed}</span>
      </span>
    </span>
  );
  if (!keyed) {
    return (
      <details className="group overflow-hidden rounded-lg border border-border bg-card">
        <summary className="cursor-pointer select-none [&::-webkit-details-marker]:hidden">
          {header}
        </summary>
        <pre tabIndex={0} className="overflow-x-auto border-t border-border py-3 text-[12px] leading-5 [contain:paint]">
          {renderLines()}
        </pre>
      </details>
    );
  }
  return (
    <div className="overflow-hidden rounded-lg border border-border bg-card">
      {header}
      <div className="border-t border-border">
        {segments.map(({ start, end, key }) =>
          key ? (
            <pre key={`${start}-${end}`} tabIndex={0} className="overflow-x-auto py-1 text-[12px] leading-5 [contain:paint]">
              {renderLines(start, end)}
            </pre>
          ) : (
            <details key={`${start}-${end}`} className="border-y border-border/70 bg-muted/20">
              <summary className="cursor-pointer px-4 py-1.5 text-[11px] text-muted-foreground">
                Show {end - start} hidden lines
              </summary>
              <pre tabIndex={0} className="overflow-x-auto py-1 text-[12px] leading-5 [contain:paint]">
                {renderLines(start, end)}
              </pre>
            </details>
          ),
        )}
        {annotation ? (
          <div
            role="note"
            aria-label="Key code note"
            className="border-t border-border bg-muted/50 px-4 py-3 text-sm leading-6 text-foreground"
          >
            {annotation}
          </div>
        ) : null}
      </div>
    </div>
  );
}

function normalizeEvidenceSteps(
  rawSteps: readonly { readonly title: string; readonly detail: string }[],
): { readonly title: string; readonly detail: string }[] {
  const cleaned = rawSteps.map((step) => ({
    title: stripMarkdown(step.title).trim(),
    detail: stripMarkdown(step.detail).trim(),
  }));
  if (cleaned.length < 3) return cleaned;
  const prev = cleaned[cleaned.length - 2]!;
  const last = cleaned[cleaned.length - 1]!;
  const isFixTitle = (title: string) =>
    /^(?:security\s+fix|ai\s+fix|fix\b|the\s+fix\b|enforced\s+security\s+boundary)/i.test(
      title,
    );
  if ((isFixTitle(prev.title) && isFixTitle(last.title)) || prev.detail === last.detail) {
    const generic = new Set([
      "AI-assisted change",
      "AI change",
      "AI fix",
      "Fix",
      "Security fix",
      "Enforced security boundary",
      "Root cause",
    ]);
    const mergedTitle = !generic.has(prev.title) ? prev.title : last.title;
    return [
      ...cleaned.slice(0, -2),
      { title: mergedTitle, detail: last.detail || prev.detail },
    ];
  }
  return cleaned;
}

export function CanonicalCaseEvidence({
  item,
  displayId,
  meta,
  extraLinks = [],
}: {
  readonly item: ResearchCase;
  readonly displayId?: string;
  readonly meta?: ReactNode;
  readonly extraLinks?: readonly { readonly id: string; readonly label: string }[];
}) {
  const visibleId = displayId ?? preferredCaseId(item);
  const evidence = item.code_evidence;
  const candidateFiles = displayFiles(item, "candidate");
  const fixFiles = displayFiles(item, "fix");
  const hasFix = item.minimum_fix_set.length > 0;
  const incomplete =
    item.contribution_class === "AI_INCOMPLETE_REMEDIATION" &&
    Boolean(item.ir_chain);
  const steps = normalizeEvidenceSteps(evidence?.steps ?? []);
  const rightStep =
    [...steps].reverse().find((step) => /\bfix\b/i.test(step.title)) ??
    (steps.length >= 3 ? steps[2] : steps[1]);
  const leftStep =
    steps.length >= 3
      ? steps[1]
      : steps.find((step) => !/\bfix\b/i.test(step.title));
  const introStep = steps.length >= 3 ? steps[0] : null;
  const summary = findingSummary(item);
  const cleanSummary = summary ? stripMarkdown(summary).trim() : "";
  const cleanHeadline = stripMarkdown(item.headline).trim();
  const pageHeading =
    cleanHeadline || cleanSummary || contributionHeadline(item.contribution_class);
  const showLeadSummary = Boolean(
    cleanHeadline &&
      cleanSummary &&
      cleanSummary.toLowerCase() !== cleanHeadline.toLowerCase(),
  );
  const blurb = advisoryBlurb(item);
  const hunkAnnotation = (hunk: ResearchCodeHunk) =>
    hunk.annotation ? stripMarkdown(hunk.annotation).trim() || null : null;
  const candidateModel =
    item.ai_provenance?.coverage === "complete" &&
    item.ai_provenance?.family
      ? getAiToolLabel(item)
      : "an AI coding tool";
  const candidateSource = commitSource(
    evidence?.candidate_url,
    item.repository,
    item.candidate_set[0] ?? "",
  );
  const fixSource = commitSource(
    evidence?.fix_url,
    item.repository,
    item.minimum_fix_set[0] ?? candidateSource.sha,
  );
  const codeHunks = (evidence?.display_hunks ?? []).map((hunk) => {
    const label: DiffRole =
      hunk.role === "candidate"
        ? "AI-assisted change"
        : hunk.role === "fix"
          ? "Fix"
          : "Comparison";
    const anchors =
      label === "AI-assisted change"
        ? (evidence?.required_anchors?.candidate ?? [])
        : label === "Fix"
          ? (evidence?.required_anchors?.fix ?? [])
          : [
              ...(evidence?.required_anchors?.candidate ?? []),
              ...(evidence?.required_anchors?.fix ?? []),
            ];
    return {
      hunk,
      label,
      ...(label === "AI-assisted change" ? candidateSource : fixSource),
      annotation: hunkAnnotation(hunk),
      anchors,
    };
  });
  const codeGroups = [
    {
      label: "AI-assisted change" as const,
      title: "AI-assisted change",
      hunks: codeHunks.filter((item) => item.label === "AI-assisted change"),
    },
    {
      label: "Fix" as const,
      title: "Security fix",
      hunks: codeHunks.filter((item) => item.label === "Fix"),
    },
    {
      label: "Comparison" as const,
      title: "Curated comparison",
      hunks: codeHunks.filter((item) => item.label === "Comparison"),
    },
  ].filter((group) => group.hunks.length > 0);
  const hasCode = codeHunks.length > 0;
  const groupAnchor = (label: string) =>
    label === "AI-assisted change"
      ? "ai-assisted-change"
      : label === "Fix"
        ? "security-fix"
        : "comparison";
  const fileCount = (hunks: readonly { hunk: ResearchCodeHunk }[]) => {
    const files = new Set(hunks.map(({ hunk }) => hunk.file)).size;
    return `${files} ${files === 1 ? "file" : "files"}`;
  };
  const jumpLinks = [
    { id: "cause-and-fix", label: incomplete ? "Fix history" : "Root cause and fix" },
    ...(evidence && hasCode
      ? codeGroups.map((group) => ({
          id: groupAnchor(group.label),
          label: `${group.title} (${fileCount(group.hunks)})`,
        }))
      : []),
    ...extraLinks,
  ];
  return (
    <section className="space-y-12">
      <div className="grid items-start gap-8 xl:grid-cols-[minmax(0,1fr)_22rem]">
        <div className="min-w-0 space-y-8">
          <div>
            <h1 className="max-w-4xl text-balance text-2xl font-semibold leading-snug tracking-[-0.025em] sm:text-[1.75rem]">
              {pageHeading}
            </h1>
            {showLeadSummary ? (
              <p className="mt-3 max-w-3xl text-base leading-7 text-muted-foreground">
                {cleanSummary}
              </p>
            ) : null}
            <p className="meta-list mt-3 text-sm text-muted-foreground">
              <span>
                How AI contributed:{" "}
                <span className="font-medium text-foreground">
                  {formatContributionClass(item.contribution_class)}
                </span>
              </span>
              {meta}
            </p>
            {item.publication_status === "provisional" ? (
              <p className="mt-3 border-l-2 border-amber-500 pl-3 text-sm text-muted-foreground">
                Provisional finding. Full causal and release verification remains incomplete.
              </p>
            ) : null}
            {blurb && blurb !== cleanSummary && blurb !== summary ? (
              <AdvisoryDisclosure text={blurb} className="mt-3" />
            ) : null}
            <MechanismDisclosure
              item={item}
              summaryText={cleanSummary}
              className="mt-5"
            />
            {jumpLinks.length > 1 ? (
              <nav
                aria-label="On this page"
                className="mt-5 flex gap-2 text-sm print:hidden"
              >
                <span className="shrink-0 text-muted-foreground">Jump to:</span>
                <span className="meta-list">
                  {jumpLinks.map((link) => (
                    <span key={link.id}>
                      <a href={`#${link.id}`} className="text-primary hover:underline">
                        {link.label}
                      </a>
                    </span>
                  ))}
                </span>
              </nav>
            ) : null}
          </div>

          {introStep && !incomplete ? (
            <div className="grid gap-2 border-y border-border py-4 sm:grid-cols-[8rem_1fr]">
              <p className="text-sm font-medium">AI-assisted change</p>
              <p className="text-sm leading-6 text-muted-foreground">
                {introStep.detail}
              </p>
            </div>
          ) : null}

          {incomplete ? (
            <div id="cause-and-fix" className="scroll-mt-20">
              <IncompleteRemediationFlow item={item} displayId={visibleId} />
            </div>
          ) : (
            <div
              id="cause-and-fix"
              className="grid min-w-0 scroll-mt-20 items-stretch gap-3 sm:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)]"
            >
              <CauseFixCard
                tone="bad"
                kicker="Root cause"
                title={cardStepTitle(leftStep, rootCauseTitle(item))}
                detail={
                  leftStep?.detail ??
                  "The AI-assisted change below is where the vulnerable behavior appears."
                }
                repository={candidateSource.repository}
                shas={item.candidate_set}
                sources={item.candidate_sources}
                files={candidateFiles}
                authorship={`AI-assisted change: ${candidateModel}`}
              />
              <ChainArrow />
              <CauseFixCard
                tone={hasFix ? "good" : "warn"}
                kicker={hasFix ? "Fix" : "Fix status"}
                title={hasFix ? cardStepTitle(rightStep, "Security fix") : "No public fix identified"}
                detail={
                  hasFix
                    ? (rightStep?.detail ??
                      "The minimum fix commit below closes the same vulnerable path.")
                    : "No minimum fix commit has been established for this finding."
                }
                repository={fixSource.repository}
                shas={item.minimum_fix_set}
                files={fixFiles}
                authorship={hasFix ? fixAuthorship(item) : "Fix status unresolved"}
              />
            </div>
          )}
        </div>
        <CaseFactsCard item={item} />
      </div>

      {evidence && hasCode ? (
        <div className="space-y-8" aria-label="Code evidence">
          {codeGroups.map((group) => (
            <section
              key={group.label}
              id={groupAnchor(group.label)}
              className="scroll-mt-20 space-y-3"
            >
              <h2 className="flex items-center gap-2 text-base font-semibold">
                <span
                  aria-hidden="true"
                  className={`h-2.5 w-2.5 rounded-full ${
                    group.label === "AI-assisted change"
                      ? "bg-amber-500"
                      : group.label === "Fix"
                        ? "bg-emerald-600"
                        : "bg-primary"
                  }`}
                />
                {group.title}
              </h2>
              {group.hunks.map(({ hunk, label, repository, sha, annotation, anchors }, index) => (
                <DiffHunk
                  key={`${label}-${index}-${hunk.file}`}
                  hunk={hunk}
                  repository={repository}
                  sha={sha}
                  label={label}
                  annotation={annotation}
                  anchors={anchors}
                />
              ))}
            </section>
          ))}
          {evidence.candidate_patch_sha256 && evidence.fix_patch_sha256 ? (
            <details className="text-xs text-muted-foreground">
              <summary className="cursor-pointer">Patch fingerprints</summary>
              <p className="mt-2 break-all font-mono text-[10px] leading-5">
                AI-assisted change {evidence.candidate_patch_sha256}
                {" · "}Fix {evidence.fix_patch_sha256}
              </p>
            </details>
          ) : null}
        </div>
      ) : (
        <div className="space-y-4 border-y border-border py-5">
          <div>
            <p className="section-kicker">What went wrong</p>
            <h2 className="mt-2 text-lg font-semibold">
              {rootCauseTitle(item)}
            </h2>
          </div>
          {blurb ? (
            <p className="max-w-3xl text-sm leading-6 text-muted-foreground">
              {blurb}
            </p>
          ) : null}
          {evidence?.unavailable_reason ? (
            <p className="max-w-3xl border-l-2 border-amber-400 pl-3 text-sm leading-6 text-muted-foreground">
              <span className="font-semibold text-foreground">
                Why no code diff is shown:
              </span>{" "}
              {evidence.unavailable_reason}
            </p>
          ) : null}
          <dl className="max-w-3xl space-y-4 text-sm">
            <div>
              <dt className="font-medium">The problem</dt>
              <dd className="mt-1 leading-6 text-muted-foreground">
                {whatWentWrong(item)}
              </dd>
            </div>
            {missingCheck(item) ? (
              <div>
                <dt className="font-medium">Missing check</dt>
                <dd className="mt-1 leading-6 text-muted-foreground">
                  {missingCheck(item)}
                </dd>
              </div>
            ) : null}
            {whatClosedIt(item) ? (
              <div>
                <dt className="font-medium">What closed it</dt>
                <dd className="mt-1 leading-6 text-muted-foreground">
                  {whatClosedIt(item)}
                </dd>
              </div>
            ) : null}
          </dl>
        </div>
      )}

    </section>
  );
}
