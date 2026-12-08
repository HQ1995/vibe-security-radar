from repository_policy import (
    classify_repository,
    detect_cross_product_dispersion,
    is_metadata_repository,
    is_non_product_reference_url,
    is_product_repository,
)


def test_ubuntu_tracker_is_metadata_not_vulnerable_code() -> None:
    assert is_metadata_repository("https://git.launchpad.net/ubuntu-cve-tracker")


def test_eclipse_security_trackers_are_metadata_not_vulnerable_code() -> None:
    for url in (
        "https://gitlab.eclipse.org/security/cve-assignement",
        "https://gitlab.eclipse.org/security/vulnerability-reports",
    ):
        assert is_metadata_repository(url)


def test_advisory_databases_are_metadata() -> None:
    for url in (
        "https://github.com/pypa/advisory-database",
        "https://github.com/rubysec/ruby-advisory-db",
        "https://github.com/owncloud/security-advisories",
        "https://github.com/cosmwasm/advisories",
    ):
        assert is_metadata_repository(url)
        assert not is_product_repository(url)


def test_upstream_project_is_code_candidate() -> None:
    for repo in (
        "https://github.com/openssl/openssl",
        "https://github.com/torvalds/linux",
        "pocket-id/pocket-id",
        "pocketbase/pocketbase",
        "pmmp/PocketMine-MP",
        "projectdiscovery/nuclei",
        "payloadcms/payload",
        "requarks/wiki",
        "suitenumerique/docs",
    ):
        assert not is_metadata_repository(repo)
        assert is_product_repository(repo), f"false positive exclusion on {repo}"


def test_poc_cve_dump_exploit_and_facade_classification() -> None:
    cases = [
        ("3em0/cve_repo", {}, "POC_OR_CVE_DUMP"),
        ("xyh4ck/iot_poc", {}, "POC_OR_CVE_DUMP"),
        ("xpp3901/cve_apply", {"description": "cve\u7533\u8bf7"}, "POC_OR_CVE_DUMP"),
        ("kirlic123/iotvulner", {"description": "\u6f0f\u6d1e\u5e93"}, "POC_OR_CVE_DUMP"),
        ("wnaspy/cve", {}, "POC_OR_CVE_DUMP"),
        ("ejpir/cve-2025-55182-poc", {}, "POC_OR_CVE_DUMP"),
        ("projectdiscovery/nuclei-templates", {}, "EXPLOIT_OR_TEMPLATE_COLLECTION"),
        ("rapid7/metasploit-framework", {}, "EXPLOIT_OR_TEMPLATE_COLLECTION"),
        ("anthropics/claude-code", {}, "NO_SOURCE_FACADE_OR_DOCS"),
        ("wazuh/wazuh-documentation", {}, "NO_SOURCE_FACADE_OR_DOCS"),
        ("cashubtc/nuts", {}, "NO_SOURCE_FACADE_OR_DOCS"),
        ("aianytime/awesome-mcp-server", {}, "NO_SOURCE_FACADE_OR_DOCS"),
    ]
    for repo, kwargs, expected in cases:
        ok, reason = classify_repository(repo, **kwargs)
        assert not ok, f"{repo} should be excluded"
        assert reason == expected, f"{repo}: got {reason}, want {expected}"


def test_docs_wiki_distinguishes_real_software_from_doc_only() -> None:
    ok, _ = classify_repository("acme/wiki", primary_language="TypeScript", stars=500)
    assert ok
    ok_doc, reason_doc = classify_repository(
        "acme/wiki",
        primary_language=None,
        root_entries=[{"name": "README.md", "type": "blob"}, {"name": "docs", "type": "tree"}],
    )
    assert not ok_doc
    assert reason_doc == "NO_SOURCE_FACADE_OR_DOCS"


def test_non_product_reference_urls_rejected() -> None:
    assert is_non_product_reference_url("https://github.com/pypa/advisory-database/blob/main/vulns/a.yaml")
    assert is_non_product_reference_url("https://github.com/xyh4ck/iot_poc/blob/main/CVE-2026-1.md")
    assert is_non_product_reference_url("https://github.com/user-attachments/files/1234/poc.txt")
    assert not is_non_product_reference_url("https://github.com/pocketbase/pocketbase/commit/abcdef1234567")


def test_cross_product_dispersion_catches_multi_vendor_cve_dumps() -> None:
    summaries = [
        "SQL injection in AlphaApp 1.0",
        "XSS in BetaSuite 2.0",
        "RCE in GammaPortal 3.0",
        "CSRF in DeltaManager 4.0",
        "SSRF in EpsilonEngine 5.0",
    ]
    assert detect_cross_product_dispersion("vendor/dump", summaries, strong_ref_count=0)
    assert not detect_cross_product_dispersion("vendor/dump", summaries, strong_ref_count=1)
    assert not detect_cross_product_dispersion(
        "alphaorg/alphaapp",
        ["SQLi in AlphaApp 1", "XSS in AlphaApp 2", "RCE in AlphaApp 3"],
        strong_ref_count=0,
    )
