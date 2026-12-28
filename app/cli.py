"""Command-line interface for Mini Devin."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path

from app import __version__
from app.analyzers.llm import llm_status
from app.analyzers.tools import tool_availability
from app.config import Settings
from app.github_client import GitHubError
from app.pipeline import ReviewPipeline
from app.report import generate_json, generate_markdown
from app.utils import InvalidInputError


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="mini-devin",
        description="Mini Devin - AI-powered code review for GitHub pull requests.",
    )
    parser.add_argument("--version", action="version", version=f"mini-devin {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    review = sub.add_parser("review", help="Analyze a GitHub Pull Request URL")
    review.add_argument("pr_url", help="https://github.com/owner/repo/pull/<number>")
    review.add_argument("--format", choices=["md", "json"], default="md")
    review.add_argument("--out", help="Write the report to this file instead of stdout")
    review.add_argument("--no-llm", action="store_true", help="Use deterministic analyzers only")

    serve = sub.add_parser("serve", help="Start the FastAPI backend")
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)

    ui = sub.add_parser("ui", help="Start the Streamlit dashboard")
    ui.add_argument("--port", type=int, default=8501)

    sub.add_parser("health", help="Show analyzer tool and LLM availability")
    return parser


def _cmd_review(args: argparse.Namespace) -> int:
    settings = Settings()
    if args.no_llm:
        settings = settings.model_copy(update={"llm_provider": "none"})
    try:
        report = ReviewPipeline(settings=settings).run(args.pr_url)
    except InvalidInputError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    except GitHubError as exc:
        print(f"Error: {exc.message}", file=sys.stderr)
        return 2
    output = generate_json(report) if args.format == "json" else generate_markdown(report)
    if args.out:
        try:
            Path(args.out).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"Error: could not write report: {exc}", file=sys.stderr)
            return 2
        print(
            f"Review {report.id}: {len(report.findings)} finding(s), "
            f"risk={report.overall_risk}. Report written to {args.out}"
        )
    else:
        print(output, end="")
    return 0


def _cmd_serve(args: argparse.Namespace) -> int:
    import uvicorn

    from app.api import create_app

    uvicorn.run(create_app(Settings()), host=args.host, port=args.port, log_level="info")
    return 0


def _cmd_ui(args: argparse.Namespace) -> int:
    script = Path(__file__).resolve().parent.parent / "streamlit_app.py"
    cmd = [
        sys.executable, "-m", "streamlit", "run", str(script),
        "--server.address", "127.0.0.1", "--server.port", str(args.port),
    ]
    return subprocess.run(cmd, check=False).returncode


def _cmd_health() -> int:
    settings = Settings()
    data = {
        "version": __version__,
        "tools": tool_availability(settings),
        "llm": llm_status(settings),
        "database_path": settings.database_path,
    }
    print(json.dumps(data, indent=2))
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    if args.command == "review":
        return _cmd_review(args)
    if args.command == "serve":
        return _cmd_serve(args)
    if args.command == "ui":
        return _cmd_ui(args)
    if args.command == "health":
        return _cmd_health()
    parser.print_help()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
