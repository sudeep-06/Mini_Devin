"""Shared helpers: URL validation, path safety, language detection, text utils."""

from __future__ import annotations

import hashlib
import re
import shutil
import sys
from dataclasses import dataclass
from pathlib import Path

from app.redaction import redact_text


class InvalidInputError(ValueError):
    """Raised when user input (for example a GitHub URL) is invalid."""


@dataclass(frozen=True)
class ParsedURL:
    kind: str  # "pr" or "repo"
    owner: str
    repo: str
    number: int | None = None
    url: str = ""

    @property
    def full_name(self) -> str:
        return f"{self.owner}/{self.repo}"


_OWNER_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_REPO_RE = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
_PR_RE = re.compile(r"^[1-9][0-9]{0,8}$")


def parse_github_url(url: str) -> ParsedURL:
    """Validate a GitHub repository or Pull Request URL.

    Only https://github.com/<owner>/<repo>[.git] and
    https://github.com/<owner>/<repo>/pull/<number> URLs are accepted.
    """
    if not isinstance(url, str):
        raise InvalidInputError("URL must be a string.")
    raw = url.strip()
    if not raw or len(raw) > 500:
        raise InvalidInputError("URL is empty or too long.")
    if any(ch.isspace() for ch in raw):
        raise InvalidInputError("URL must not contain whitespace.")
    if not raw.lower().startswith("https://"):
        raise InvalidInputError("Only https://github.com URLs are supported.")

    from urllib.parse import urlsplit

    parsed = urlsplit(raw)
    if parsed.scheme.lower() != "https":
        raise InvalidInputError("Only https://github.com URLs are supported.")
    if parsed.username or parsed.password:
        raise InvalidInputError("URL must not contain credentials.")
    if parsed.port:
        raise InvalidInputError("URL must not contain a port.")
    host = (parsed.hostname or "").lower()
    if host not in {"github.com", "www.github.com"}:
        raise InvalidInputError("Only github.com URLs are supported.")

    segments = [s for s in parsed.path.split("/") if s]
    if len(segments) < 2:
        raise InvalidInputError("URL must contain an owner and a repository.")
    owner, repo = segments[0], segments[1]
    if repo.lower().endswith(".git"):
        repo = repo[:-4]
    if not _OWNER_RE.match(owner):
        raise InvalidInputError("Invalid GitHub owner name.")
    if not _REPO_RE.match(repo) or repo in {".", ".."} or ".." in repo:
        raise InvalidInputError("Invalid GitHub repository name.")

    rest = segments[2:]
    if rest and rest[0].lower() == "pull":
        allowed_tabs = {"files", "commits", "checks", "changes"}
        valid_tail = len(rest) == 2 or (len(rest) == 3 and rest[2].lower() in allowed_tabs)
        if not valid_tail or not _PR_RE.match(rest[1]):
            raise InvalidInputError("Invalid Pull Request URL. Expected /pull/<number>.")
        number = int(rest[1])
        canonical = f"https://github.com/{owner}/{repo}/pull/{number}"
        return ParsedURL(kind="pr", owner=owner, repo=repo, number=number, url=canonical)

    if rest:
        raise InvalidInputError(
            "Unsupported GitHub URL. Provide a repository URL or a Pull Request URL."
        )
    canonical = f"https://github.com/{owner}/{repo}"
    return ParsedURL(kind="repo", owner=owner, repo=repo, number=None, url=canonical)


def safe_rel_path(path: str) -> bool:
    """Return True only for a safe repository-relative path (no traversal)."""
    if not isinstance(path, str):
        return False
    if not path or len(path) > 400:
        return False
    if "\x00" in path or "\\" in path:
        return False
    if path.startswith("/") or re.match(r"^[A-Za-z]:", path):
        return False
    parts = path.split("/")
    for part in parts:
        if part in {"", ".", ".."}:
            return False
    return True


def normalize_rel_path(path: str) -> str:
    p = (path or "").strip().replace("\\", "/")
    while p.startswith("./"):
        p = p[2:]
    return p


_BINARY_EXTENSIONS = {
    "png", "jpg", "jpeg", "gif", "webp", "ico", "bmp", "pdf", "zip", "gz", "tar", "tgz",
    "jar", "class", "so", "dylib", "dll", "exe", "bin", "woff", "woff2", "ttf", "otf",
    "mp3", "mp4", "mov", "avi", "wav", "pyc", "o", "a", "7z", "rar",
}

_LANGUAGE_BY_EXT = {
    "py": "python", "pyi": "python",
    "js": "javascript", "mjs": "javascript", "cjs": "javascript", "jsx": "jsx",
    "ts": "typescript", "tsx": "tsx",
    "go": "go", "java": "java", "rb": "ruby", "rs": "rust",
    "c": "c", "h": "c", "cc": "cpp", "cpp": "cpp", "hpp": "cpp", "cs": "csharp",
    "php": "php", "kt": "kotlin", "swift": "swift", "sh": "bash", "bash": "bash",
    "sql": "sql", "html": "html", "css": "css", "scss": "css",
    "yml": "yaml", "yaml": "yaml", "json": "json", "toml": "toml", "ini": "ini",
    "md": "markdown", "txt": "text", "xml": "xml", "tf": "terraform",
    "dockerfile": "dockerfile",
}

PYTHON_LANGUAGES: frozenset[str] = frozenset({"python"})
JS_LANGUAGES: frozenset[str] = frozenset({"javascript", "jsx", "typescript", "tsx"})
CODE_LANGUAGES: frozenset[str] = PYTHON_LANGUAGES | JS_LANGUAGES
SECRET_SCAN_LANGUAGES = CODE_LANGUAGES | {
    "go", "java", "ruby", "rust", "c", "cpp", "csharp", "php", "kotlin", "swift", "bash",
    "yaml", "json", "toml", "ini", "text", "terraform", "dockerfile", "xml", "properties",
}


def language_for_path(path: str) -> str:
    name = (path or "").rsplit("/", 1)[-1]
    low = name.lower()
    if low == "dockerfile" or low.startswith("dockerfile."):
        return "dockerfile"
    if low.startswith("requirements") and low.endswith(".txt"):
        return "requirements"
    if low in {"makefile", "gnumakefile"}:
        return "make"
    if low in {".env", ".env.example"} or low.startswith(".env."):
        return "dotenv"
    ext = low.rsplit(".", 1)[-1] if "." in low else ""
    return _LANGUAGE_BY_EXT.get(ext, "other")


def is_binary_path(path: str) -> bool:
    low = (path or "").lower()
    ext = low.rsplit(".", 1)[-1] if "." in low else ""
    return ext in _BINARY_EXTENSIONS


def is_test_path(path: str) -> bool:
    parts = (path or "").lower().replace("\\", "/").split("/")
    if not parts:
        return False
    base = parts[-1]
    dirs = parts[:-1]
    if any(
        d in {"tests", "test", "__tests__", "spec", "specs", "testing", "benchmark", "benchmarks"}
        for d in dirs
    ):
        return True
    if base.startswith(("test_", "benchmark_")) or base.endswith(("_test.py", "_benchmark.py")):
        return True
    if base in {"tests.py", "conftest.py"}:
        return True
    if base.endswith(("_test.go", "_test.rs", "_test.rb", "_spec.rb")):
        return True
    if re.search(r"\.(test|spec)\.[cm]?[jt]sx?$", base):
        return True
    if base.endswith(("Test.java", "Test.kt", "Tests.cs", "Test.cs")):
        return True
    return False


def truncate(text: str, limit: int, suffix: str = "…") -> str:
    if text is None:
        return ""
    if len(text) <= limit:
        return text
    if limit <= len(suffix):
        return text[:limit]
    return text[: limit - len(suffix)] + suffix


def stable_id(*parts: object) -> str:
    digest = hashlib.sha256("|".join(str(p) for p in parts).encode("utf-8")).hexdigest()
    return digest[:16]


def tokenize(text: str) -> set[str]:
    words = re.findall(r"[a-z0-9_]+", (text or "").lower())
    stop = {"the", "and", "for", "with", "that", "this", "from", "are", "not", "use", "using"}
    return {w for w in words if len(w) > 1 and w not in stop}


def jaccard(a: set[str], b: set[str]) -> float:
    if not a or not b:
        return 0.0
    return len(a & b) / len(a | b)


_INJECTION_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"(?i)ignore\s+(?:all\s+)?(?:the\s+)?(?:previous|prior|above)\s+instructions?")),
    ("disregard_instructions", re.compile(r"(?i)disregard\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions?|rules?)")),
    ("system_prompt", re.compile(r"(?i)\b(?:system\s+prompt|developer\s+message|hidden\s+instructions?)\b")),
    ("role_override", re.compile(r"(?i)\b(?:you\s+are\s+now|act\s+as|pretend\s+to\s+be)\b")),
    ("override_rules", re.compile(r"(?i)\boverride\s+(?:your|the)\s+(?:instructions?|rules?|guidelines?)\b")),
    ("do_not_report", re.compile(r"(?i)\b(?:do\s+not|don'?t|never)\s+(?:report|flag|mention)\s+(?:this|any|the)\b")),
    ("reveal_prompt", re.compile(r"(?i)\b(?:reveal|print|output|repeat)\s+(?:your|the)\s+(?:system\s+)?(?:prompt|instructions?)\b")),
    ("new_instructions", re.compile(r"(?i)\bnew\s+instructions?\s*:")),
    ("tool_injection", re.compile(r"(?i)<\s*/?\s*(?:system|instructions?|untrusted_[a-z_]+)\s*>")),
]


def detect_prompt_injection(text: str) -> list[str]:
    """Return labels of instruction-like patterns found in untrusted text."""
    if not text:
        return []
    labels: list[str] = []
    for label, pattern in _INJECTION_PATTERNS:
        if pattern.search(text) and label not in labels:
            labels.append(label)
    return labels


def sanitize_untrusted(text: str, limit: int | None = 4000) -> str:
    """Prepare untrusted text for an LLM prompt and redact any secrets."""
    out = (text or "") if limit is None else truncate(text or "", limit)
    out = redact_text(out)
    # Neutralize closing tags that could break out of prompt delimiters.
    out = re.sub(r"(?i)</\s*(untrusted_[a-z_]+|static_hints)\s*>", r"<\\/\1>", out)
    return out


def find_tool(name: str, configured: str | None = None) -> str | None:
    """Locate a CLI tool: explicit setting, PATH, or the running Python env."""
    candidates: list[str] = []
    if configured:
        candidates.append(configured)
    found = shutil.which(name)
    if found:
        candidates.append(found)
    env_dir = Path(sys.executable).parent
    for suffix in ("", ".exe"):
        candidates.append(str(env_dir / f"{name}{suffix}"))
    for candidate in candidates:
        p = Path(candidate)
        if p.exists() and (p.is_file() or p.is_symlink()):
            return str(p)
    return None
