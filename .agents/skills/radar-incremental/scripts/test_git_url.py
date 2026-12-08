from __future__ import annotations

import pytest

from git_url import (
    parse_commit_url,
    parse_pr_url,
    parse_repo_url,
)


class TestParseCommitUrlGitHub:
    def test_basic(self):
        ref = parse_commit_url("https://github.com/rails/rails/commit/abc123def456")
        assert ref is not None
        assert ref.host == "github.com"
        assert ref.owner == "rails"
        assert ref.repo == "rails"
        assert ref.sha == "abc123def456"
        assert ref.repo_url == "https://github.com/rails/rails"

    def test_full_sha(self):
        sha = "a" * 40
        ref = parse_commit_url(f"https://github.com/owner/repo/commit/{sha}")
        assert ref is not None
        assert ref.sha == sha

    def test_http(self):
        ref = parse_commit_url("http://github.com/owner/repo/commit/abc123")
        assert ref is not None
        assert ref.host == "github.com"

    def test_trailing_slash(self):
        ref = parse_commit_url("https://github.com/owner/repo/commit/abc123/")
        assert ref is not None
        assert ref.sha == "abc123"

    def test_with_query_params(self):
        ref = parse_commit_url("https://github.com/owner/repo/commit/abc123?diff=split")
        assert ref is not None
        assert ref.sha == "abc123"

    def test_with_fragment(self):
        ref = parse_commit_url("https://github.com/owner/repo/commit/abc123#diff-file")
        assert ref is not None
        assert ref.sha == "abc123"

    def test_short_sha(self):
        ref = parse_commit_url("https://github.com/owner/repo/commit/abc1234")
        assert ref is not None
        assert ref.sha == "abc1234"

    def test_too_short_sha(self):
        ref = parse_commit_url("https://github.com/owner/repo/commit/abc")
        assert ref is None


class TestParseCommitUrlGitLab:
    def test_public_gitlab(self):
        ref = parse_commit_url("https://gitlab.com/tortoisegit/tortoisegit/-/commit/abc123def456")
        assert ref is not None
        assert ref.host == "gitlab.com"
        assert ref.owner == "tortoisegit"
        assert ref.repo == "tortoisegit"
        assert ref.sha == "abc123def456"
        assert ref.repo_url == "https://gitlab.com/tortoisegit/tortoisegit"

    def test_nested_group(self):
        ref = parse_commit_url("https://gitlab.com/gitlab-org/security-products/analyzers/-/commit/abc123")
        assert ref is not None
        assert ref.host == "gitlab.com"
        assert ref.owner == "gitlab-org/security-products"
        assert ref.repo == "analyzers"
        assert ref.sha == "abc123"

    def test_self_hosted_gnome(self):
        ref = parse_commit_url("https://gitlab.gnome.org/GNOME/glib/-/commit/abc123def456")
        assert ref is not None
        assert ref.host == "gitlab.gnome.org"
        assert ref.owner == "GNOME"
        assert ref.repo == "glib"

    def test_self_hosted_freedesktop(self):
        ref = parse_commit_url("https://gitlab.freedesktop.org/xorg/xserver/-/commit/abc123def456")
        assert ref is not None
        assert ref.host == "gitlab.freedesktop.org"
        assert ref.owner == "xorg"
        assert ref.repo == "xserver"

    def test_drupalcode(self):
        ref = parse_commit_url("https://git.drupalcode.org/project/drupal/-/commit/abc123def456")
        assert ref is not None
        assert ref.host == "git.drupalcode.org"
        assert ref.owner == "project"
        assert ref.repo == "drupal"

    def test_deeply_nested_group(self):
        ref = parse_commit_url("https://gitlab.com/a/b/c/d/repo/-/commit/abc123def456")
        assert ref is not None
        assert ref.owner == "a/b/c/d"
        assert ref.repo == "repo"

    def test_trailing_slash(self):
        ref = parse_commit_url("https://gitlab.com/owner/repo/-/commit/abc123/")
        assert ref is not None
        assert ref.sha == "abc123"


class TestParseCommitUrlBitbucket:
    def test_basic(self):
        ref = parse_commit_url("https://bitbucket.org/owner/repo/commits/abc123def456")
        assert ref is not None
        assert ref.host == "bitbucket.org"
        assert ref.owner == "owner"
        assert ref.repo == "repo"
        assert ref.sha == "abc123def456"
        assert ref.repo_url == "https://bitbucket.org/owner/repo"

    def test_with_query(self):
        ref = parse_commit_url("https://bitbucket.org/owner/repo/commits/abc123?at=main")
        assert ref is not None
        assert ref.sha == "abc123"


class TestParseCommitUrlInvalid:
    def test_not_a_url(self):
        assert parse_commit_url("not a url") is None

    def test_random_url(self):
        assert parse_commit_url("https://example.com/some/page") is None

    def test_github_non_commit(self):
        assert parse_commit_url("https://github.com/owner/repo/issues/1") is None

    def test_github_blob(self):
        assert parse_commit_url("https://github.com/owner/repo/blob/main/file.py") is None

    def test_empty(self):
        assert parse_commit_url("") is None

    def test_gist(self):
        assert parse_commit_url("https://gist.github.com/user/abc123") is None

    def test_non_hex_sha(self):
        assert parse_commit_url("https://github.com/owner/repo/commit/not-a-sha") is None

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/prefix/https://github.com/owner/repo/commit/abc123",
            "https://github.com.evil.example/owner/repo/commit/abc123",
            "https://evil.example/prefix/https://bitbucket.org/owner/repo/commits/abc123",
        ],
    )
    def test_embedded_known_host_is_not_a_commit_origin(self, url: str):
        assert parse_commit_url(url) is None


class TestParsePrUrlGitHub:
    def test_basic(self):
        ref = parse_pr_url("https://github.com/owner/repo/pull/42")
        assert ref is not None
        assert ref.host == "github.com"
        assert ref.owner == "owner"
        assert ref.repo == "repo"
        assert ref.number == 42
        assert ref.repo_url == "https://github.com/owner/repo"

    def test_with_trailing_path(self):
        ref = parse_pr_url("https://github.com/owner/repo/pull/42/files")
        assert ref is not None
        assert ref.number == 42


class TestParsePrUrlGitLab:
    def test_merge_request(self):
        ref = parse_pr_url("https://gitlab.com/owner/repo/-/merge_requests/17")
        assert ref is not None
        assert ref.host == "gitlab.com"
        assert ref.owner == "owner"
        assert ref.repo == "repo"
        assert ref.number == 17

    def test_self_hosted(self):
        ref = parse_pr_url("https://gitlab.gnome.org/GNOME/glib/-/merge_requests/99")
        assert ref is not None
        assert ref.host == "gitlab.gnome.org"
        assert ref.number == 99

    def test_nested_group(self):
        ref = parse_pr_url("https://gitlab.com/group/sub/repo/-/merge_requests/5")
        assert ref is not None
        assert ref.owner == "group/sub"
        assert ref.repo == "repo"


class TestParsePrUrlBitbucket:
    def test_basic(self):
        ref = parse_pr_url("https://bitbucket.org/owner/repo/pull-requests/7")
        assert ref is not None
        assert ref.host == "bitbucket.org"
        assert ref.number == 7


class TestParsePrUrlInvalid:
    def test_not_a_pr(self):
        assert parse_pr_url("https://github.com/owner/repo/issues/1") is None

    def test_empty(self):
        assert parse_pr_url("") is None

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/prefix/https://github.com/owner/repo/pull/42",
            "https://github.com.evil.example/owner/repo/pull/42",
            "https://evil.example/prefix/https://gitlab.com/owner/repo/-/merge_requests/7",
        ],
    )
    def test_embedded_known_host_is_not_a_pull_request_origin(self, url: str):
        assert parse_pr_url(url) is None


class TestParseRepoUrl:
    def test_github(self):
        result = parse_repo_url("https://github.com/rails/rails")
        assert result == ("github.com", "rails", "rails")

    def test_github_with_trailing_path(self):
        result = parse_repo_url("https://github.com/rails/rails/tree/main/src")
        assert result == ("github.com", "rails", "rails")

    def test_gitlab(self):
        result = parse_repo_url("https://gitlab.com/tortoisegit/tortoisegit")
        assert result == ("gitlab.com", "tortoisegit", "tortoisegit")

    def test_gitlab_nested(self):
        result = parse_repo_url("https://gitlab.com/group/sub/repo")
        assert result is not None
        assert result[2] == "repo"

    def test_gitlab_self_hosted(self):
        result = parse_repo_url("https://gitlab.gnome.org/GNOME/glib")
        assert result == ("gitlab.gnome.org", "GNOME", "glib")

    @pytest.mark.parametrize(
        "url",
        [
            "https://gitlab.gnome.org/GNOME/glib/commit/5e4da714f00f6bfb2ccd6d73d61329c6f3a08429",
            "https://gitlab.gnome.org/GNOME/glib/issues/1658",
            "https://gitlab.gnome.org/GNOME/glib/merge_requests/450",
        ],
    )
    def test_gitlab_self_hosted_legacy_suffix(self, url: str):
        assert parse_repo_url(url) == ("gitlab.gnome.org", "GNOME", "glib")

    def test_gitlab_self_hosted_legacy_blob(self):
        result = parse_repo_url(
            "https://gitlab.gnome.org/GNOME/pango/blob/master/pango/pango-bidi-type.c"
        )
        assert result == ("gitlab.gnome.org", "GNOME", "pango")

    def test_bitbucket(self):
        result = parse_repo_url("https://bitbucket.org/owner/repo")
        assert result == ("bitbucket.org", "owner", "repo")

    def test_trailing_slash(self):
        result = parse_repo_url("https://github.com/owner/repo/")
        assert result == ("github.com", "owner", "repo")

    def test_trailing_dot_git(self):
        result = parse_repo_url("https://github.com/owner/repo.git")
        assert result == ("github.com", "owner", "repo")

    def test_ssh_transport(self):
        result = parse_repo_url("ssh://git@gitlab.com/group/sub/repo.git")
        assert result == ("gitlab.com", "group/sub", "repo")

    def test_scp_transport(self):
        result = parse_repo_url("git@github.com:owner/repo.git")
        assert result == ("github.com", "owner", "repo")

    @pytest.mark.parametrize(
        "url",
        [
            "https://github.com/advisories/GHSA-f377-557w-vjgv",
            "https://github.com/apps/copilot",
            "https://github.com/security/advisories",
            "git@github.com:advisories/GHSA-f377-557w-vjgv.git",
        ],
    )
    def test_rejects_reserved_github_top_level_paths(self, url: str):
        assert parse_repo_url(url) is None

    def test_reserved_word_is_valid_as_a_repository_name(self):
        result = parse_repo_url("https://github.com/security-team/advisories")
        assert result == ("github.com", "security-team", "advisories")

    @pytest.mark.parametrize(
        "url",
        [
            "https://evil.example/prefix/https://github.com/owner/repo",
            "https://github.com.evil.example/owner/repo",
            "https://evil.example/prefix/https://bitbucket.org/owner/repo",
            "https://evil.example/prefix/https://gitlab.com/group/repo",
        ],
    )
    def test_embedded_known_host_is_not_a_repository_origin(self, url: str):
        assert parse_repo_url(url) is None

    def test_invalid(self):
        assert parse_repo_url("https://example.com/something") is None

    def test_empty(self):
        assert parse_repo_url("") is None


class TestExtendedForgesAndRanking:
    def test_patch_and_diff_commit_urls(self):
        sha = "a" * 40
        for ext in (".patch", ".diff"):
            ref = parse_commit_url(f"https://github.com/acme/app/commit/{sha}{ext}")
            assert ref is not None
            assert ref.sha == sha
            assert ref.repo_url == "https://github.com/acme/app"

    def test_rejects_users_and_user_attachments(self):
        for url in (
            "https://github.com/users/alice/projects/1",
            "https://github.com/user-attachments/files/12345/poc.txt",
            "https://github.com/gist/deadbeef",
        ):
            assert parse_repo_url(url) is None

    def test_non_github_forges(self):
        from git_url import canonical_repo_slug, canonical_repo_url, rank_product_repositories

        kernel = parse_commit_url("https://git.kernel.org/stable/c/1234567890abcdef1234567890abcdef12345678")
        assert kernel is not None
        assert kernel.host == "git.kernel.org"
        assert "linux" in kernel.repo_url

        gs = parse_commit_url("https://chromium.googlesource.com/chromium/src/+/abcdef1234567890")
        assert gs is not None
        assert gs.host == "chromium.googlesource.com"
        assert gs.repo == "src"

        cb = parse_repo_url("https://codeberg.org/forgejo/forgejo/commit/abcdef1234567")
        assert cb == ("codeberg.org", "forgejo", "forgejo")

        assert parse_repo_url("https://sourceware.org/bugzilla/show_bug.cgi?id=123") is None
        sw = parse_repo_url("https://sourceware.org/git/glibc.git")
        assert sw is not None and sw[0] == "sourceware.org"

        assert canonical_repo_slug("https://github.com/Acme/App.git") == "Acme/App"
        assert canonical_repo_url("https://github.com/Acme/App/issues/1") == "https://github.com/Acme/App"

        # Truncated-slug pruning: pytest-dev/pytes pruned in favor of pytest-dev/pytest
        ranked = rank_product_repositories([
            "https://github.com/pytest-dev/pytes",
            "https://github.com/pytest-dev/pytest/commit/abcdef1234567890",
            "https://github.com/pypa/advisory-database/blob/main/a.yaml",
        ])
        assert ranked[0][1].lower() == "https://github.com/pytest-dev/pytest"
        assert all("pytes" != r[1].rsplit("/", 1)[-1] for r in ranked)
        assert all("advisory-database" not in r[1] for r in ranked)
