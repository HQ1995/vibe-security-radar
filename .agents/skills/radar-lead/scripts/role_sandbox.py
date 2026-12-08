"""Construct the filesystem for one local role session, including its checkpoint resume."""
import json
import os
from pathlib import Path
import re
import shutil
import stat
import tomllib

REPO = Path(__file__).resolve().parents[4]


def role_paths(scratch, out):
    # Only grant prepared role directories. A typo or a redirected lane must fail closed.
    scratch, out = scratch.absolute(), out.absolute()
    case = out.parent
    if (scratch != case / "scratch" / out.name or not (case / "case.json").is_file()
            or not re.fullmatch(r"auditor[1-9][0-9]*|factcheck|adjudicator|reviewer", out.name)):
        raise ValueError("expected an assigned case role and its matching scratch directory")
    for path in (out, scratch):
        if path.resolve() != path or not path.is_dir():
            raise ValueError(f"role directory missing or redirected: {path}")
        for base, dirs, files in os.walk(path):
            for name in dirs:
                entry = Path(base) / name
                if entry.is_symlink():
                    raise ValueError(f"directory symlink in writable directory: {entry}")
            for name in files:
                entry = Path(base) / name
                info = entry.lstat()
                if not (stat.S_ISREG(info.st_mode) or stat.S_ISLNK(info.st_mode)):
                    raise ValueError(f"special file in writable directory: {path}")
                if stat.S_ISLNK(info.st_mode) and not entry.resolve().is_relative_to(case.resolve()):
                    raise ValueError(f"symlink outside case directory: {entry}")
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    raise ValueError(f"cannot grant write access to a hard-linked file in {path}")
    return scratch, out


def gateway_config(runtime):
    # Never mount the operator's Codex home, MCP credentials, sessions or hooks.
    home = runtime / ".codex"
    home.mkdir(mode=0o700)
    source = Path(os.environ.get("CODEX_HOME", Path.home() / ".codex")) / "config.toml"
    provider = tomllib.loads(source.read_text())["model_providers"]["magpie"]

    def toml_str(text: str) -> str:
        return json.dumps(text, ensure_ascii=False).replace("\x7f", "\\u007f")

    def value(item):
        if isinstance(item, dict):
            return "{" + ", ".join(f"{toml_str(k)} = {value(v)}" for k, v in item.items()) + "}"
        if isinstance(item, list):
            return "[" + ", ".join(value(v) for v in item) + "]"
        if isinstance(item, str):
            return toml_str(item)
        return json.dumps(item, ensure_ascii=False)

    (home / "config.toml").write_text("model_providers.magpie = " + value(provider) + "\n")


def command(runtime, scratch, out, executable):
    case = out.parent
    info = json.loads((case / "case.json").read_text())
    if (case.parent / "STOP").exists():
        raise ValueError("run stopped")
    seal = case / "SEAL.json"
    sealed = json.loads(seal.read_text()) if seal.exists() else {}
    lanes = info.get("lanes", ["auditor1", "auditor2"])
    focused = info.get("focused")
    route_file = case / "route.json"
    route = json.loads(route_file.read_text()) if focused and route_file.exists() else {}
    if focused and ((out.name == "factcheck" and (case / "blind.json").exists())
                    or (out.name == "auditor1" and route)
                    or (out.name in ("auditor2", "adjudicator") and route.get("path") != "expanded")):
        raise ValueError("role is frozen or requires expanded review")
    if out.name not in {*lanes, *(["factcheck"] if focused else []), "adjudicator", "reviewer"}:
        raise ValueError("role is not assigned to this case")
    if out.name in sealed:
        raise ValueError("role is sealed")
    binary = Path(shutil.which(executable) or executable).resolve(strict=True)
    cache = scratch / ".cache"
    args = ["bwrap", "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
            "--unshare-ipc", "--unshare-uts", "--cap-drop", "ALL", "--clearenv",
            "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
            "--setenv", "HOME", "/run/radar", "--setenv", "CODEX_HOME", "/run/radar/.codex",
            "--setenv", "XDG_CACHE_HOME", str(cache),
            "--setenv", "GOPATH", str(cache / "go"),
            "--setenv", "GOMODCACHE", str(cache / "go" / "pkg" / "mod"),
            "--setenv", "npm_config_cache", str(cache / "npm"),
            "--setenv", "npm_config_prefix", str(cache / "npm-prefix"),
            "--setenv", "PIP_CACHE_DIR", str(cache / "pip"),
            "--setenv", "UV_CACHE_DIR", str(cache / "uv"),
            "--setenv", "GIT_CONFIG_GLOBAL", "/dev/null",
            "--setenv", "GIT_CONFIG_NOSYSTEM", "1",
            "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "LANG", "C.UTF-8",
            "--bind", str(runtime), "/run/radar"]

    def readonly(path, dest=None):
        args.extend(["--ro-bind", str(path), str(dest or path)])

    for path in ("/usr", "/etc", "/bin", "/sbin", "/lib", "/lib64"):
        if Path(path).exists():
            readonly(path)
    readonly(binary, "/opt/radar/codex")
    for name in ("codex-code-mode-host", "codex-exec-server"):
        if (binary.parent / name).is_file():
            readonly(binary.parent / name, "/opt/radar/" + name)
    for module in ("radar_case", "radar_submission", "audit_envelope", "audit_record_gates",
                   "audit_reduction_gate", "radar_focus", "radar_dossier", "compare_slots", "claims", "ledger_store"):
        readonly(REPO / "scripts" / (module + ".py"))
    for path in (REPO / ".agents/skills", REPO / ".venv",
                 REPO / ".ai-slop/state/repos", REPO / "AGENTS.md"):
        if path.exists():
            readonly(path)
    readonly(case)
    # Hide scratch, other opinions and leader receipts. Only sealed source lanes are
    # visible to the adjudicator and reviewer. The case mount follows atomic metadata updates.
    hidden = []
    visible = set()
    if out.name in ("adjudicator", "reviewer"):
        visible.update(["auditor1", "factcheck"] if route.get("path") == "direct" else lanes)
        if focused:
            visible.add("factcheck")
        if out.name == "reviewer" and route.get("path") != "direct":
            visible.add("adjudicator")
        if not visible <= sealed.keys():
            raise ValueError("required deliveries must be sealed")
    elif focused:
        # A full second auditor may be requested after a return. Hide earlier decisions.
        for path in case.iterdir():
            if path.is_file() and (path.name in ("state.json", "route.json", "blind.json") or
                                   path.name.startswith(("gate", "decision", "SEAL-v"))):
                readonly("/dev/null", path)
    for path in case.iterdir():
        if path.is_dir() and path.name not in {"inputs", out.name, *visible}:
            args.extend(["--tmpfs", str(path)])
            hidden.append(path)
    assignment = case / "assignments" / (out.name + ".md")
    if assignment.is_file():
        readonly(assignment)
    args.extend(["--bind", str(scratch), str(scratch), "--bind", str(out), str(out)])
    for path in hidden:
        args.extend(["--remount-ro", str(path)])
    args.extend(["--chdir", str(scratch), "--remount-ro", "/", "--", "/opt/radar/codex"])
    return args
