"""Typer CLI: trusted fixture-only, no arbitrary execution."""

import pathlib
import typer
from .core import Task, build_task, canonical, load_json, MAX_PATCH
from .runner import run_fixture
from .report import check_report, markdown

app = typer.Typer(no_args_is_help=True)
CODES = {"PASS": 0, "FAIL": 1, "INCONCLUSIVE": 2, "MANUAL REVIEW": 3}


@app.command()
def task(fixture: str = "A", max_repairs: int = 0):
    """Emit enrolled task JSON."""
    try:
        typer.echo(canonical(build_task(fixture, max_repairs).model_dump()).decode(), nl=False)
    except (ValueError, KeyError):
        raise typer.Exit(4) from None


@app.command()
def verify(
    fixture: str = "A",
    max_repairs: int = 0,
    task_file: pathlib.Path | None = None,
    patch_file: pathlib.Path | None = None,
    human: bool = False,
    mode: str = "trusted_fixture_only",
):
    """Execute an exact enrolled fixture; other bytes fail closed."""
    if mode == "arbitrary":
        # Intentionally no subprocess or candidate file execution.
        typer.echo(
            canonical(
                {
                    "decision": "INCONCLUSIVE",
                    "reason": "ARBITRARY_CONTAINMENT_NOT_VERIFIED",
                    "execution_mode": "arbitrary_refused",
                    "containment_verified": False,
                    "commands": [],
                    "publication": "not_authorized",
                }
            ).decode(),
            nl=False,
        )
        raise typer.Exit(2)
    if mode != "trusted_fixture_only":
        raise typer.Exit(4)
    try:
        if task_file:
            with task_file.open("rb") as f:
                raw = f.read(1024 * 1024 + 1)
            t = Task.model_validate(load_json(raw))
        else:
            t = build_task(fixture, max_repairs)
        if patch_file:
            with patch_file.open("rb") as p:
                patch = p.read(MAX_PATCH + 1)
        else:
            patch = None
        result = run_fixture(t, patch)
        check_report(result)
    except (ValueError, KeyError, OSError):
        typer.echo("Invalid input; no arbitrary execution authorized.", err=True)
        raise typer.Exit(4) from None
    typer.echo(markdown(result) if human else canonical(result).decode(), nl=False)
    raise typer.Exit(CODES[result["body"]["decision"]])


if __name__ == "__main__":
    app()
