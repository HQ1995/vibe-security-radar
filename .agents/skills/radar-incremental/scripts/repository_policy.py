from __future__ import annotations

from pathlib import PurePosixPath
import re
from urllib.parse import urlsplit

_METADATA_REPOSITORY_PATTERN = re.compile(
    r"advisory[_-]?(?:database|db)|"
    r"security[_-]?advisories|"
    r"vulndb|"
    r"github\.com/github/advisory-database|"
    r"cvelistV5|"
    r"cve-?assign(?:e?ment|ment)|"
    r"cve-?tracker|"
    r"advisory/advisories|"
    r"vuln-?list|"
    r"security-?tracker|"
    r"vulnerability-?reports?|"
    r"vulnerability-?disclosures?|"
    r"osv-?datasets|"
    r"ubuntu-cve-tracker|"
    r"cisagov/csaf|"
    r"(?:^|/)product-security$|"
    r"(?:^|/)security-bulletins?$|"
    r"(?:^|/)advisories$",
    re.IGNORECASE,
)

# Legitimate software products whose names start with or include security/poc substrings.
_SAFE_PRODUCT_REPOS: frozenset[str] = frozenset({
    "projectdiscovery/nuclei",
    "pocket-id/pocket-id",
    "pocketbase/pocketbase",
    "pmmp/pocketmine-mp",
    "cmusphinx/pocketsphinx",
    "the-pocket/pocketflow",
    "pocoproject/poco",
    "payloadcms/payload",
    "jhb-software/payload-plugins",
    "delmaredigital/payload-puck",
    "vulnerability-lookup/vulnerability-lookup",
    "vulnogram/vulnogram",
    "shadd0wtaka/zen-ai-pentest",
    "keygraphhq/shannon",
    "lintsinghua/deepaudit",
    "grisuno/lazyown",
    "wangyihang/githacker",
    "archivebox/archivebox",
    "espocrm/espocrm",
    "requarks/wiki",
    "suitenumerique/docs",
    "apache/lucene-solr",
    "msgpack/msgpack-c",
    "graphql-hive/envelop",
    "daytonaio/daytona",
    "letta-ai/letta",
    "nextcloud/viewer",
})

# Known no-source / facade / docs / announcement / spec repos whose default branch
# does not carry the vulnerable product source code.
_KNOWN_NO_SOURCE_FACADES: frozenset[str] = frozenset({
    "anthropics/claude-code",
    "dotnet/announcements",
    "umbraco/umbraco.forms.issues",
    "hytalemodding/wiki",
    "cashubtc/nuts",
    "forceinjection/ai-fundamentals",
    "kubewarden/docs",
    "aianytime/awesome-mcp-server",
    "wazuh/wazuh-documentation",
})

# PoC / exploit / CVE-dump / third-party patch-mirror repository names.
# Deliberately uses `pocs?([_-]|$)` (never `^poc[_-]?`) so `pocket*` and `poco` never match.
_POC_OR_CVE_DUMP_REPO_PATTERN = re.compile(
    r"(?:^|/)(?:"
    r"pocs?(?:[_-]|$)"
    r"|cve(?:[_-]|\d|$)"
    r"|cves?(?:[_-]|$)"
    r"|cnvd(?:[_-]|\d|$)"
    r"|cnnvd(?:[_-]|\d|$)"
    r"|mycve\w*"
    r"|cvereport\w*"
    r"|cvesmarz\w*"
    r"|cve_apply"
    r"|cve_repo"
    r"|ai-cve"
    r"|iot[_-]?poc"
    r"|iotvulner\w*"
    r"|iot-vulnerable"
    r"|pocvuldb"
    r"|public_exp"
    r"|proofs$"
    r"|vul[_-]?db(?:[_-]\w+)?"
    r"|vulns?(?:[_-]|$)"
    r"|vulnby\w*"
    r"|binaryaudit"
    r"|semvulllm"
    r"|0day\w*"
    r"|zero-?day\w*"
    r"|exploits?(?:[_-]|$)"
    r"|bug[_-]?reports?(?:[_-]|$)"
    r"|proof[_-]?of[_-]?concept\w*"
    r"|writeups?(?:[_-]|$)"
    r")"
    r"|[_-](?:pocs?|cve|cves|exploit|exploits|vulns?|vulndb|vuldb|advisories|disclosures?|security-patches|vuln-research-program)$",
    re.IGNORECASE,
)

_EXPLOIT_OR_TEMPLATE_COLLECTION_PATTERN = re.compile(
    r"(?:^|/)nuclei-templates$|"
    r"(?:^|/)rapid7/metasploit-framework$",
    re.IGNORECASE,
)

_ISSUE_TRACKER_REPO_PATTERN = re.compile(
    r"(?:^|/)[^/]*[-_.]issues?$|"
    r"(?:^|/)(?:announcements?|discussions?|awesome-[a-z0-9._-]+)$",
    re.IGNORECASE,
)

_DOCS_OR_WIKI_NAME_PATTERN = re.compile(
    r"(?:^|/)(?:wiki|docs|documentation)$",
    re.IGNORECASE,
)

_PROGRAMMING_LANGUAGES = frozenset({
    "Python", "JavaScript", "TypeScript", "Go", "Rust", "Java", "Kotlin", "C", "C++",
    "C#", "Ruby", "PHP", "Swift", "Scala", "Elixir", "Erlang", "Haskell", "OCaml",
    "Lua", "Perl", "Dart", "Zig", "Vue", "Svelte", "Shell", "Objective-C", "Clojure",
})

# Reference URL patterns that point to exploit modules, templates, bug trackers, or PoC blobs
# rather than the vulnerable product's source code.
_NON_PRODUCT_REF_URL_PATTERN = re.compile(
    r"/modules/exploits/|"
    r"/nuclei-templates/|"
    r"/bugzilla/show_bug\.cgi|"
    r"support-content-notification|"
    r"/blob/[^/]+/.*(?:cve[-_]\d{4}|poc|exploit|vuln).*\.(?:md|txt|pdf|py|sh|html|yaml|yml)$|"
    r"^https?://github\.com/(?:advisories/GHSA-|user-attachments/|users/)|"
    r"^https?://gist\.github\.com/|"
    r"pypa/advisory-database|rubysec/ruby-advisory-db|github/advisory-database",
    re.IGNORECASE,
)

# Description cues (including Unicode-escaped CJK terms for vulnerability dump / CVE application)
# used when live repository metadata is available.
_NON_PRODUCT_DESC_PATTERN = re.compile(
    r"\b(?:"
    r"advisory[- ]?database"
    r"|security[- ]?advisories"
    r"|vulnerability[- ]?(?:database|db|reports?|disclosures?|research\s+program|poc|pocs|list|archive|collection)"
    r"|proof[- ]?of[- ]?concept"
    r"|cve[- ]?(?:poc|pocs|list|reports?|tracker|database|collection|archive|disclosures?|submission|submit|request|research)"
    r"|make\s+cve\s+request"
    r"|some\s+exps?\s+of\s+cve"
    r"|public\s+exp\s+for\s+vulnerabilities"
    r"|this\s+repository\s+contains\s+cves?\s+affecting"
    r"|security\s+patches\s+for\s+unpatched"
    r"|nuclei[- ]?templates"
    r"|database\s+of\s+vulnerable"
    r"|publicly\s+communicate\s+advisories"
    r")\b"
    r"|\u6f0f\u6d1e\u5e93"
    r"|cve\u7533\u8bf7"
    r"|ai-agent\u5199\u7684cve",
    re.IGNORECASE,
)

_SOURCE_DIRS: frozenset[str] = frozenset({
    "src", "lib", "libs", "pkg", "pkgs", "packages", "cmd", "app", "apps", "internal",
    "core", "include", "crates", "modules", "plugins", "components", "server", "client",
    "frontend", "backend", "api", "web", "ui", "cli", "bin", "scripts", "tools", "utils",
    "python", "go", "rust", "java", "js", "ts", "cpp", "c", "ruby", "php", "dotnet",
    "swift", "kernel", "drivers", "fs", "net", "mm", "arch", "ext", "extension",
    "extensions", "services", "service", "engine", "runtime", "compiler", "parser", "sdk",
    "shared", "common", "source", "sources", "code", "workspace", "submodules", "vendor",
    "third_party", "buildtools",
})

_SOURCE_EXTS: frozenset[str] = frozenset({
    ".py", ".js", ".ts", ".tsx", ".jsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt",
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".cs", ".rb", ".php", ".swift", ".scala",
    ".ex", ".exs", ".erl", ".hs", ".ml", ".lua", ".pl", ".pm", ".r", ".dart", ".zig",
    ".nim", ".v", ".sol", ".vue", ".svelte", ".astro", ".sh", ".ps1", ".el", ".clj",
    ".groovy", ".f90", ".m", ".mm", ".cmake",
})

_BUILD_FILES: frozenset[str] = frozenset({
    "package.json", "cargo.toml", "go.mod", "pyproject.toml", "setup.py", "setup.cfg",
    "pom.xml", "build.gradle", "build.gradle.kts", "gemfile", "composer.json",
    "cmakelists.txt", "makefile", "meson.build", "build.zig", "mix.exs", "rebar.config",
    "pubspec.yaml", "dockerfile", "build.sbt", "stack.yaml", "cabal.project", "deno.json",
    "bun.lock", "tsconfig.json", "vite.config.ts", "vite.config.js", "webpack.config.js",
    "manage.py", "artisan", "rakefile", "configure.ac", "configure.in", "sconstruct",
    "build", "workspace", "build.bazel", "module.bazel", "flake.nix", "justfile",
    "action.yml", "action.yaml",
})

_CVE_TREE_FILE_RE = re.compile(r"(?:^|[_-])cve[-_]\d{4}", re.IGNORECASE)


def _normalize_repo_slug(repo_or_url: str) -> str:
    text = (repo_or_url or "").strip()
    if "://" in text:
        sp = urlsplit(text)
        host = (sp.hostname or "").lower()
        path = sp.path.strip("/")
        if path.endswith(".git"):
            path = path[:-4]
        if host == "github.com":
            parts = path.split("/")
            return "/".join(parts[:2]).lower() if len(parts) >= 2 else path.lower()
        return f"{host}/{path}".lower()
    if text.endswith(".git"):
        text = text[:-4]
    return text.strip("/").lower()


def is_metadata_repository(repo_url: str) -> bool:
    return bool(_METADATA_REPOSITORY_PATTERN.search(repo_url or ""))


def is_non_product_reference_url(url: str) -> bool:
    return bool(_NON_PRODUCT_REF_URL_PATTERN.search(url or ""))


def classify_repository(
    repo_or_url: str,
    *,
    description: str | None = None,
    primary_language: str | None = None,
    root_entries: list[dict] | None = None,
    stars: int | None = None,
    is_empty: bool = False,
) -> tuple[bool, str | None]:
    """Classify whether a repository is an eligible product source tree.

    Returns ``(True, None)`` for eligible product source repositories and
    ``(False, reason)`` for metadata trackers, PoC/CVE dumps, exploit/template
    collections, issue-tracker/docs facades, or empty repositories.
    """
    slug = _normalize_repo_slug(repo_or_url)
    if not slug:
        return (False, "EMPTY_REPOSITORY")
    if is_empty:
        return (False, "EMPTY_REPOSITORY")

    if slug in _SAFE_PRODUCT_REPOS:
        return (True, None)
    if slug in _KNOWN_NO_SOURCE_FACADES:
        return (False, "NO_SOURCE_FACADE_OR_DOCS")
    if is_metadata_repository(repo_or_url) or is_metadata_repository(slug):
        return (False, "METADATA_OR_ADVISORY_DB")
    if _EXPLOIT_OR_TEMPLATE_COLLECTION_PATTERN.search(slug):
        return (False, "EXPLOIT_OR_TEMPLATE_COLLECTION")
    if _POC_OR_CVE_DUMP_REPO_PATTERN.search(slug):
        # Distinguish real prototype software apps ending in `-poc` (e.g. `foo-poc` with
        # `src/` + build manifests + tests) from actual CVE/exploit/IoT PoC dumps.
        has_vuln_keyword = bool(re.search(r"(?:cve|vuln|exploit|0day|iot|exp|poc[-_]?s?$|advis)", slug, re.I))
        strict_vuln_slug = bool(re.search(r"(?:cve|vuln|exploit|0day|iot|advis|security[-_]patch)", slug, re.I))
        if not strict_vuln_slug and root_entries is not None:
            has_app_src = any(
                e.get("type") == "tree" and str(e.get("name") or "").lower() in _SOURCE_DIRS
                for e in root_entries if isinstance(e, dict)
            )
            has_app_build = any(
                e.get("type") == "blob" and str(e.get("name") or "").lower() in _BUILD_FILES
                for e in root_entries if isinstance(e, dict)
            )
            has_app_tests = any(
                e.get("type") == "tree" and str(e.get("name") or "").lower() in {"test", "tests", "spec", "__tests__"}
                for e in root_entries if isinstance(e, dict)
            )
            if has_app_src and has_app_build and has_app_tests and (primary_language or "") in _PROGRAMMING_LANGUAGES:
                pass
            else:
                return (False, "POC_OR_CVE_DUMP")
        elif has_vuln_keyword:
            return (False, "POC_OR_CVE_DUMP")
        else:
            return (False, "POC_OR_CVE_DUMP")
    if _ISSUE_TRACKER_REPO_PATTERN.search(slug):
        return (False, "ISSUE_TRACKER_OR_ANNOUNCEMENTS")
    if _DOCS_OR_WIKI_NAME_PATTERN.search(slug):
        lang = (primary_language or "").strip()
        if not lang or lang not in _PROGRAMMING_LANGUAGES:
            return (False, "NO_SOURCE_FACADE_OR_DOCS")

    desc = (description or "").strip()
    if desc and _NON_PRODUCT_DESC_PATTERN.search(desc):
        return (False, "POC_OR_CVE_DUMP")

    if root_entries is not None:
        names = [str(e.get("name") or "") for e in root_entries if isinstance(e, dict)]
        has_src_dir = any(
            e.get("type") in ("tree", "commit") and str(e.get("name") or "").lower() in _SOURCE_DIRS
            for e in root_entries if isinstance(e, dict)
        )
        has_submodule = any(
            e.get("type") == "commit" or str(e.get("name") or "").lower() == ".gitmodules"
            for e in root_entries if isinstance(e, dict)
        )
        has_src_file = any(
            e.get("type") == "blob" and PurePosixPath(str(e.get("name") or "")).suffix.lower() in _SOURCE_EXTS
            for e in root_entries if isinstance(e, dict)
        )
        has_build = has_submodule or any(
            e.get("type") == "blob" and (
                str(e.get("name") or "").lower() in _BUILD_FILES
                or str(e.get("name") or "").lower().endswith((".csproj", ".sln", ".gemspec", ".podspec", ".cabal"))
            )
            for e in root_entries if isinstance(e, dict)
        )
        cve_files = [n for n in names if _CVE_TREE_FILE_RE.search(n)]
        if len(cve_files) >= 2 and not has_build and not has_src_dir:
            return (False, "POC_OR_CVE_DUMP")
        lang = (primary_language or "").strip()
        if (
            not has_src_dir
            and not has_src_file
            and not has_build
            and lang in ("", "Markdown", "HTML", "TeX", "Text", "YAML", "JSON")
        ):
            if stars is None or stars <= 1000 or not any(
                e.get("type") == "tree" and not str(e.get("name") or "").startswith(".")
                and str(e.get("name") or "").lower() not in {"docs", "doc", "assets", "images", "patches", "examples", "2024", "2025", "2026"}
                for e in root_entries if isinstance(e, dict)
            ):
                return (False, "NO_SOURCE_FACADE_OR_DOCS")

    return (True, None)


def is_product_repository(
    repo_or_url: str,
    *,
    description: str | None = None,
    primary_language: str | None = None,
    root_entries: list[dict] | None = None,
    stars: int | None = None,
    is_empty: bool = False,
) -> bool:
    ok, _ = classify_repository(
        repo_or_url,
        description=description,
        primary_language=primary_language,
        root_entries=root_entries,
        stars=stars,
        is_empty=is_empty,
    )
    return ok


def detect_cross_product_dispersion(
    repo: str,
    advisory_summaries: list[str],
    strong_ref_count: int,
    *,
    min_summaries: int = 3,
    max_mention_rate: float = 0.25,
) -> bool:
    """Detect arbitrary-named third-party PoC/advisory aggregators spanning unrelated products.

    Fires only when a repository has zero commit/PR/release/advisory references
    and fewer than ``max_mention_rate`` of its advisory summaries mention any
    identifying token of the repository name.
    """
    if strong_ref_count > 0:
        return False
    non_empty = [s.strip().lower() for s in advisory_summaries if isinstance(s, str) and s.strip()]
    if len(non_empty) < min_summaries:
        return False
    slug = _normalize_repo_slug(repo)
    tokens = [
        tok for tok in re.split(r"[/._-]", slug)
        if len(tok) >= 3 and tok not in {"com", "org", "git", "pub", "scm", "www", "net", "io", "dev", "app"}
    ]
    if not tokens:
        return False
    mentions = sum(1 for s in non_empty if any(tok in s for tok in tokens))
    return (mentions / len(non_empty)) < max_mention_rate

