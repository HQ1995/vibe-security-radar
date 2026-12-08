from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import urlsplit


@dataclass(frozen=True)
class GitCommitRef:
    host: str
    owner: str
    repo: str
    sha: str
    repo_url: str


@dataclass(frozen=True)
class GitPrRef:
    host: str
    owner: str
    repo: str
    number: int
    repo_url: str

    @property
    def url(self) -> str:
        if self.host == "github.com":
            return f"https://github.com/{self.owner}/{self.repo}/pull/{self.number}"
        if self.host == "bitbucket.org":
            return f"https://bitbucket.org/{self.owner}/{self.repo}/pull-requests/{self.number}"
        return f"https://{self.host}/{self.owner}/{self.repo}/-/merge_requests/{self.number}"


_GITLAB_SELF_HOSTED_RE = re.compile(r"^gitlab\.[a-z0-9.-]+$", re.IGNORECASE)


_GITLAB_PROJECT_SUFFIX_MARKERS = (
    "/tree/",
    "/blob/",
    "/raw/",
    "/tags",
    "/releases",
    "/commit/",
    "/commits/",
    "/compare/",
    "/issues/",
    "/merge_requests/",
    "/wikis/",
    "/pipelines/",
)


def _strip_gitlab_browsing_suffix(path: str) -> str:
    project_path = path.split("/-/", 1)[0]
    for marker in _GITLAB_PROJECT_SUFFIX_MARKERS:
        project_path = project_path.split(marker, 1)[0]
    return project_path

_SCP_REPO_RE = re.compile(r"^(?:(?P<user>[^/@:\s]+)@)?(?P<host>[^/:\s]+):(?P<path>[^\s]+)$")
_REPO_URL_SCHEMES = frozenset({"http", "https", "ssh", "git+ssh", "git"})
_DEFAULT_PORTS = {"http": 80, "https": 443, "ssh": 22, "git+ssh": 22, "git": 9418}

_GITHUB_NON_REPO_OWNERS = frozenset(
    {
        "about",
        "advisories",
        "apps",
        "blog",
        "collections",
        "contact",
        "customer-stories",
        "discussions",
        "enterprise",
        "events",
        "explore",
        "features",
        "gist",
        "github",
        "issues",
        "login",
        "marketplace",
        "new",
        "notifications",
        "orgs",
        "pricing",
        "pulls",
        "readme",
        "search",
        "security",
        "settings",
        "signup",
        "site",
        "sponsors",
        "team",
        "topics",
        "user-attachments",
        "users",
    }
)

_KNOWN_FORGE_HOSTS = frozenset(
    {
        "codeberg.org",
        "salsa.debian.org",
        "invent.kde.org",
        "code.videolan.org",
        "framagit.org",
        "git.sr.ht",
    }
)

_KNOWN_CGIT_HOSTS = frozenset(
    {
        "git.savannah.gnu.org",
        "cgit.git.savannah.gnu.org",
        "git.savannah.nongnu.org",
        "cgit.git.savannah.nongnu.org",
        "gitweb.git.savannah.gnu.org",
        "cgit.ghostscript.com",
        "git.ffmpeg.org",
        "git.haproxy.org",
        "git.samba.org",
        "git.libssh.org",
        "git.dpkg.org",
        "git.gnunet.org",
        "git.spip.net",
        "git.tartarus.org",
        "git.hadrons.org",
        "git.mahara.org",
    }
)

_KERNEL_STABLE_REPO = ("git.kernel.org", "pub/scm/linux/kernel/git/stable", "linux")
_SHA_HEX_RE = re.compile(r"^[0-9a-fA-F]{6,40}$")


def _is_github_repository_owner(owner: str) -> bool:
    return owner.lower() not in _GITHUB_NON_REPO_OWNERS


def _transport_location(url: str) -> tuple[str, str] | None:
    raw = url.strip()
    if not raw or any(character in raw for character in ("\x00", "\r", "\n")):
        return None

    if "://" not in raw:
        scp_match = _SCP_REPO_RE.fullmatch(raw)
        if scp_match:
            host = scp_match.group("host").lower()
            path = scp_match.group("path").strip("/")
            return (host, path) if path else None
        raw = f"https://{raw}"

    parsed = urlsplit(raw)
    if parsed.scheme.lower() not in _REPO_URL_SCHEMES or not parsed.hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower()
    if port is not None and port != _DEFAULT_PORTS.get(scheme):
        host = f"{host}:{port}"
    path = parsed.path.strip("/")
    return (host, path) if path else None


def _split_gitlab_path(path: str) -> tuple[str, str]:
    parts = path.rstrip("/").split("/")
    if len(parts) < 2:
        return ("", parts[0] if parts else "")
    return ("/".join(parts[:-1]), parts[-1])


def _valid_gitlab_project_path(path: str) -> bool:
    parts = path.strip("/").split("/")
    return len(parts) >= 2 and all(
        part not in {"", ".", ".."} and ":" not in part and "\\" not in part for part in parts
    )


def _clean_repo_pair(owner: str, repo: str) -> tuple[str, str] | None:
    if owner in {"", ".", ".."} or ":" in owner or "\\" in owner:
        return None
    clean_repo = repo[:-4] if repo.endswith(".git") else repo
    if clean_repo in {"", ".", ".."} or ":" in clean_repo or "\\" in clean_repo:
        return None
    return (owner, clean_repo)


def _query_id(url: str) -> str | None:
    raw = url.strip()
    if "://" not in raw:
        return None
    parsed = urlsplit(raw)
    for item in parsed.query.split("&"):
        if "=" in item:
            k, v = item.split("=", 1)
            if k in ("id", "h") and _SHA_HEX_RE.fullmatch(v):
                return v
    return None


def _parse_kernel_org(host: str, path: str, url: str) -> tuple[tuple[str, str, str] | None, str | None]:
    if host != "git.kernel.org":
        return (None, None)
    # Canonical short links used by Linux CNA: https://git.kernel.org/stable/c/<sha> or /linus/<sha>
    short = re.fullmatch(r"(?:stable/c|linus)/([0-9a-fA-F]{6,40})(?:\.(?:patch|diff))?(?:/.*)?", path)
    if short:
        return (_KERNEL_STABLE_REPO, short.group(1))
    if path.startswith("pub/scm/linux/kernel/git/"):
        sha = _query_id(url)
        if not sha:
            m = re.search(r"/commit/([0-9a-fA-F]{6,40})", path)
            if m:
                sha = m.group(1)
        if "linux" in path:
            return (_KERNEL_STABLE_REPO, sha)
    # Generic git.kernel.org/pub/scm/<...>/<repo>.git
    if path.startswith("pub/scm/"):
        base = re.split(r"/(?:commit|log|tree|plain|patch|diff|snapshot)(?:/|$)", path, maxsplit=1)[0]
        if base.endswith(".git"):
            base = base[:-4]
        if _valid_gitlab_project_path(base):
            owner, repo = _split_gitlab_path(base)
            return ((host, owner, repo), _query_id(url))
    return (None, None)


def _parse_googlesource(host: str, path: str) -> tuple[tuple[str, str, str] | None, str | None]:
    if not host.endswith(".googlesource.com") or host == ".googlesource.com":
        return (None, None)
    sha = None
    proj = path
    if "/+/" in path:
        proj, tail = path.split("/+/", 1)
        cand = tail.split("/", 1)[0].split("^", 1)[0]
        if _SHA_HEX_RE.fullmatch(cand):
            sha = cand
    elif "/+log/" in path:
        proj = path.split("/+log/", 1)[0]
    proj = proj.strip("/")
    if proj.endswith(".git"):
        proj = proj[:-4]
    if not proj or proj.startswith("+"):
        return (None, None)
    parts = proj.split("/")
    if any(part in {"", ".", ".."} or ":" in part or "\\" in part for part in parts):
        return (None, None)
    if len(parts) == 1:
        return ((host, "", parts[0]), sha)
    return ((host, "/".join(parts[:-1]), parts[-1]), sha)


def parse_commit_url(url: str) -> GitCommitRef | None:
    location = _transport_location(url)
    if location is None:
        return None
    host, path = location

    if host == "github.com":
        m = re.fullmatch(
            r"([^/]+)/([^/]+)/commit/([0-9a-fA-F]{6,40})(?:\.(?:patch|diff))?(?:/.*)?",
            path,
        )
        if m and _is_github_repository_owner(m.group(1)):
            pair = _clean_repo_pair(m.group(1), m.group(2))
            if pair:
                owner, repo = pair
                sha = m.group(3)
                return GitCommitRef(
                    host="github.com",
                    owner=owner,
                    repo=repo,
                    sha=sha,
                    repo_url=f"https://github.com/{owner}/{repo}",
                )
        return None

    if host == "bitbucket.org":
        m = re.fullmatch(
            r"([^/]+)/([^/]+)/commits/([0-9a-fA-F]{6,40})(?:/.*)?",
            path,
        )
        if m:
            pair = _clean_repo_pair(m.group(1), m.group(2))
            if pair:
                owner, repo = pair
                sha = m.group(3)
                return GitCommitRef(
                    host="bitbucket.org",
                    owner=owner,
                    repo=repo,
                    sha=sha,
                    repo_url=f"https://bitbucket.org/{owner}/{repo}",
                )
        return None

    if host == "git.kernel.org":
        parsed_repo, sha = _parse_kernel_org(host, path, url)
        if parsed_repo and sha:
            h, owner, repo = parsed_repo
            return GitCommitRef(h, owner, repo, sha, f"https://{h}/{owner}/{repo}")
        return None

    if host.endswith(".googlesource.com"):
        parsed_repo, sha = _parse_googlesource(host, path)
        if parsed_repo and sha:
            h, owner, repo = parsed_repo
            repo_url = f"https://{h}/{owner}/{repo}" if owner else f"https://{h}/{repo}"
            return GitCommitRef(h, owner, repo, sha, repo_url)
        return None

    if host == "codeberg.org":
        m = re.fullmatch(r"([^/]+)/([^/]+)/commit/([0-9a-fA-F]{6,40})(?:\.(?:patch|diff))?(?:/.*)?", path)
        if m:
            pair = _clean_repo_pair(m.group(1), m.group(2))
            if pair:
                owner, repo = pair
                return GitCommitRef(host, owner, repo, m.group(3), f"https://{host}/{owner}/{repo}")
        return None

    m = re.fullmatch(
        r"(.+?)/-/commit/([0-9a-fA-F]{6,40})(?:\.(?:patch|diff))?(?:/.*)?",
        path,
    )
    if m:
        project_path, sha = m.group(1), m.group(2)
        if not _valid_gitlab_project_path(project_path):
            return None
        owner, repo = _split_gitlab_path(project_path)
        return GitCommitRef(
            host=host,
            owner=owner,
            repo=repo,
            sha=sha,
            repo_url=f"https://{host}/{owner}/{repo}",
        )

    return None


def parse_pr_url(url: str) -> GitPrRef | None:
    location = _transport_location(url)
    if location is None:
        return None
    host, path = location

    if host == "github.com":
        m = re.fullmatch(r"([^/]+)/([^/]+)/pull/(\d+)(?:/.*)?", path)
        if m and _is_github_repository_owner(m.group(1)):
            pair = _clean_repo_pair(m.group(1), m.group(2))
            if pair:
                owner, repo = pair
                number = int(m.group(3))
                return GitPrRef(
                    host="github.com",
                    owner=owner,
                    repo=repo,
                    number=number,
                    repo_url=f"https://github.com/{owner}/{repo}",
                )
        return None

    if host == "bitbucket.org":
        m = re.fullmatch(
            r"([^/]+)/([^/]+)/pull-requests/(\d+)(?:/.*)?",
            path,
        )
        if m:
            pair = _clean_repo_pair(m.group(1), m.group(2))
            if pair:
                owner, repo = pair
                number = int(m.group(3))
                return GitPrRef(
                    host="bitbucket.org",
                    owner=owner,
                    repo=repo,
                    number=number,
                    repo_url=f"https://bitbucket.org/{owner}/{repo}",
                )
        return None

    m = re.fullmatch(r"(.+?)/-/merge_requests/(\d+)(?:/.*)?", path)
    if m:
        project_path, number = m.group(1), int(m.group(2))
        if not _valid_gitlab_project_path(project_path):
            return None
        owner, repo = _split_gitlab_path(project_path)
        return GitPrRef(
            host=host,
            owner=owner,
            repo=repo,
            number=number,
            repo_url=f"https://{host}/{owner}/{repo}",
        )

    return None


def parse_repo_url(url: str) -> tuple[str, str, str] | None:
    location = _transport_location(url)
    if location is None:
        return None
    host, path = location

    if host == "github.com":
        ref = parse_commit_url(url)
        if ref and _is_github_repository_owner(ref.owner):
            return (ref.host, ref.owner, ref.repo)
        pr = parse_pr_url(url)
        if pr and _is_github_repository_owner(pr.owner):
            return (pr.host, pr.owner, pr.repo)
        parts = path.split("/")
        if len(parts) >= 2 and _is_github_repository_owner(parts[0]):
            pair = _clean_repo_pair(parts[0], parts[1])
            if pair:
                return (host, pair[0], pair[1])
        return None

    if host == "bitbucket.org":
        ref = parse_commit_url(url)
        if ref:
            return (ref.host, ref.owner, ref.repo)
        pr = parse_pr_url(url)
        if pr:
            return (pr.host, pr.owner, pr.repo)
        parts = path.split("/")
        if len(parts) >= 2:
            pair = _clean_repo_pair(parts[0], parts[1])
            if pair:
                return (host, pair[0], pair[1])
        return None

    if host == "gitlab.com":
        ref = parse_commit_url(url)
        if ref:
            return (ref.host, ref.owner, ref.repo)
        pr = parse_pr_url(url)
        if pr:
            return (pr.host, pr.owner, pr.repo)
        project_path = _strip_gitlab_browsing_suffix(path)
        if project_path.endswith(".git"):
            project_path = project_path[:-4]
        if _valid_gitlab_project_path(project_path):
            owner, repo = _split_gitlab_path(project_path)
            return (host, owner, repo)
        return None

    if host == "git.kernel.org":
        parsed_repo, _ = _parse_kernel_org(host, path, url)
        return parsed_repo

    if host.endswith(".googlesource.com"):
        parsed_repo, _ = _parse_googlesource(host, path)
        return parsed_repo

    if host in _KNOWN_FORGE_HOSTS:
        project_path = _strip_gitlab_browsing_suffix(path)
        if host == "codeberg.org":
            parts = project_path.split("/")
            if len(parts) >= 2:
                pair = _clean_repo_pair(parts[0], parts[1])
                return (host, pair[0], pair[1]) if pair else None
            return None
        if host == "git.sr.ht":
            parts = project_path.split("/")
            if len(parts) >= 2 and parts[0].startswith("~"):
                pair = _clean_repo_pair(parts[0], parts[1])
                return (host, pair[0], pair[1]) if pair else None
            return None
        if project_path.endswith(".git"):
            project_path = project_path[:-4]
        if _valid_gitlab_project_path(project_path):
            owner, repo = _split_gitlab_path(project_path)
            return (host, owner, repo)
        return None

    if host == "sourceware.org":
        if path.startswith("git/"):
            rest = path[4:].split(";", 1)[0]
            rest = re.split(r"/(?:commit|log|tree|plain|patch|diff)(?:/|$)", rest, maxsplit=1)[0]
            if rest.endswith(".git"):
                rest = rest[:-4]
            if rest and ":" not in rest and "\\" not in rest and ".." not in rest.split("/"):
                parts = rest.strip("/").split("/")
                return (host, "/".join(["git", *parts[:-1]]), parts[-1]) if parts else None
        return None

    if host in _KNOWN_CGIT_HOSTS:
        clean = re.split(r"/(?:commit|log|tree|plain|patch|diff|snapshot)(?:/|$)", path, maxsplit=1)[0]
        if clean.startswith("cgit/"):
            clean = clean[5:]
        if clean.endswith(".git"):
            clean = clean[:-4]
        parts = [p for p in clean.strip("/").split("/") if p]
        if parts and all(p not in {".", ".."} and ":" not in p and "\\" not in p for p in parts):
            if len(parts) == 1:
                return (host, "", parts[0])
            return (host, "/".join(parts[:-1]), parts[-1])
        return None

    if host == "gerrit.wikimedia.org":
        m = re.match(r"r/(?:plugins/gitiles|q|c)/([^/+?]+(?:/[^/+?]+)*)", path)
        if m:
            proj = m.group(1).removesuffix(".git")
            parts = proj.split("/")
            if parts and all(p not in {"", ".", ".."} for p in parts):
                return (host, "/".join(parts[:-1]), parts[-1]) if len(parts) > 1 else (host, "", parts[0])
        return None

    ref = parse_commit_url(url)
    if ref:
        return (ref.host, ref.owner, ref.repo)
    pr = parse_pr_url(url)
    if pr:
        return (pr.host, pr.owner, pr.repo)

    is_gitlab_location = "/-/" in path or _GITLAB_SELF_HOSTED_RE.fullmatch(host)
    project_path = _strip_gitlab_browsing_suffix(path) if is_gitlab_location else path
    if project_path.endswith(".git"):
        project_path = project_path[:-4]
    if is_gitlab_location and _valid_gitlab_project_path(project_path):
        owner, repo = _split_gitlab_path(project_path)
        return (host, owner, repo)

    return None


def canonical_repo_slug(parsed_or_url: tuple[str, str, str] | str) -> str | None:
    """Format a parsed ``(host, owner, repo)`` tuple or URL into the ledger slug format."""
    if isinstance(parsed_or_url, str):
        parsed = parse_repo_url(parsed_or_url)
        if not parsed:
            return None
    else:
        parsed = parsed_or_url
    host, owner, repo = parsed
    if host == "github.com":
        return f"{owner}/{repo}"
    if owner:
        return f"{host}/{owner}/{repo}"
    return f"{host}/{repo}"


def canonical_repo_url(parsed_or_url: tuple[str, str, str] | str) -> str | None:
    if isinstance(parsed_or_url, str):
        parsed = parse_repo_url(parsed_or_url)
        if not parsed:
            return None
    else:
        parsed = parsed_or_url
    host, owner, repo = parsed
    if owner:
        return f"https://{host}/{owner}/{repo}"
    return f"https://{host}/{repo}"


def rank_product_repositories(
    urls: list[str],
    *,
    source_code_location: str | None = None,
    ghsa_id: str | None = None,
    policy_check=None,
) -> list[tuple[int, str, str]]:
    """Rank corroborated product repository candidates from strongest to weakest signal.

    Returns a sorted list of ``(priority, canonical_url, witness_url)`` tuples:
    - 5: ``source_code_location`` corroborated by a commit, PR/MR, or advisory reference
         (handles transferred repos where an older owner URL appears in advisory references)
    - 4: same-repository GHSA security advisory URL (``/{owner}/{repo}/security/advisories/{ghsa_id}``)
    - 3: commit or pull-request / merge-request URL
    - 2: release / tag / compare URL or ``source_code_location``
    - 1: generic product repository URL

    Automatically suppresses truncated slugs (e.g. ``pytest-dev/pytes``) when a
    longer commit-backed sibling (``pytest-dev/pytest``) is present.
    """
    from repository_policy import is_non_product_reference_url, is_product_repository

    check_fn = policy_check or is_product_repository
    best_by_key: dict[str, tuple[int, str, str]] = {}
    scl_key: str | None = None
    if source_code_location:
        scl_parsed = parse_repo_url(source_code_location)
        if scl_parsed:
            scl_url = canonical_repo_url(scl_parsed)
            if scl_url and check_fn(scl_url):
                scl_key = scl_url.lower()

    def consider(url: str, *, is_scl: bool = False) -> None:
        if not isinstance(url, str) or not url.strip():
            return
        if not is_scl and is_non_product_reference_url(url):
            return
        parsed = parse_repo_url(url)
        if not parsed:
            return
        repo_url = canonical_repo_url(parsed)
        if not repo_url or not check_fn(repo_url):
            return
        lower_u = url.lower()
        prio = 1
        if ghsa_id and f"/security/advisories/{ghsa_id}".lower() in lower_u:
            prio = 4
        elif parse_commit_url(url) or parse_pr_url(url):
            prio = 3
        elif is_scl or any(tok in lower_u for tok in ("/releases/", "/tags/", "/compare/", "/security/")):
            prio = 2
        key = repo_url.lower()
        if scl_key and key == scl_key and prio >= 3:
            prio = 5
        prev = best_by_key.get(key)
        if prev is None or prio > prev[0]:
            best_by_key[key] = (prio, repo_url, url)

    if source_code_location:
        consider(source_code_location, is_scl=True)
    for url in urls:
        consider(url)

    # Drop truncated slug siblings when a longer higher-priority sibling exists
    # (e.g., `pytest-dev/pytes` next to commit-backed `pytest-dev/pytest`).
    items = list(best_by_key.items())
    pruned: list[tuple[int, str, str]] = []
    for key, entry in items:
        if entry[0] < 3 and any(
            other_key != key and other_key.startswith(key) and other_entry[0] >= 3
            for other_key, other_entry in items
        ):
            continue
        pruned.append(entry)

    pruned.sort(key=lambda item: (-item[0], item[1].lower()))
    return pruned
