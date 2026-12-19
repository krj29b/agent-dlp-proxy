"""Lokalny raport z zapisu sesji agenta. Wymaga Pythona 3.12 lub nowszego."""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Never

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from benchmarks.session_analysis import analyze
from benchmarks.session_schema import Row, local

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = ROOT / ".build" / "private" / "tools.jsonl"
DEMO = ROOT / "tests" / "fixtures" / "session_analysis"


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        self.exit(2, "Sprawdź argumenty polecenia. Użyj --help.\n")


def options(argv: Sequence[str] | None) -> argparse.Namespace:
    parser = Parser(description=__doc__, allow_abbrev=False)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("tools", nargs="?", help="Eksport tools.jsonl")
    source.add_argument("--demo", action="store_true", help="Pokaż przykład")
    parser.add_argument("--session", help="Identyfikator sesji w pliku")
    parser.add_argument("--events", help="Zdarzenia proxy w formacie JSONL")
    parser.add_argument("--stats", help="Statystyki sesji w formacie JSON")
    parser.add_argument("--output", help="Zapisz raport w nowym pliku tekstowym")
    parser.set_defaults(
        command="retrospective", threshold=3, window_seconds=600, isolated=False
    )
    args = parser.parse_args(argv)
    extra = (
        args.session is not None or args.events is not None or args.stats is not None
    )
    if args.demo and extra:
        parser.error("demo")
    if not args.demo and args.tools is None:
        if PRIVATE.exists() or extra:
            args.tools = str(PRIVATE)
        else:
            print(
                "Brak .build/private/tools.jsonl. Pokazuję przykład.", file=sys.stderr
            )
            args.demo = True
    if args.demo:
        args.tools = str(DEMO / "tools.jsonl")
        args.events = str(DEMO / "events.jsonl")
        args.stats = str(DEMO / "stats.json")
    return args


def attempts(section: Row, title: str, unit: str) -> list[str]:
    if not section.get("available"):
        return [f"{title} - za mało danych."]
    lines = [f"{title} - liczba wykrytych serii: {len(section['findings'])}."]
    for item in section["findings"]:
        end = item["recovered_at"]
        result = f"sukces w kroku {end}" if end else "brak potwierdzenia poprawy"
        lines.append(
            f"  Kroki {item['first']}-{item['last']} (liczba prób: {item[unit]}), {result}."
        )
    return lines


def read_summary(reads: Row) -> list[str]:
    volume = reads["candidate_repeat_volume"]
    if not volume:
        return ["Powtórne odczyty - za mało danych."]
    lines = [
        f"Powtórne odczyty bez zmian: {volume['repeats']} z {reads['eligible_reads']}."
    ]
    for key, label in (
        ("measured_tokens", "Tokeny w powtórkach według pomiarów"),
        ("estimated_tokens", "Tokeny w powtórkach według szacunków"),
        ("bytes_only", "Bajty w powtórkach bez liczby tokenów"),
    ):
        if volume[key] is not None:
            lines.append(f"{label}: {volume[key]}.")
    if volume["repeats"]:
        lines.append(
            "Sprawdź, czy można wykorzystać poprzedni odczyt. Część powtórek może być potrzebna."
        )
    return lines


def summary(report: Row, demo: bool) -> str:
    failures = report["dead_ends"]
    reads = report["repeated_reads"]
    lines = ["DEMO - dane przykładowe" if demo else "Raport z zapisu sesji"]
    lines.extend(attempts(failures, "Powtarzanie tego samego błędu", "attempts"))
    lines.extend(
        attempts(
            failures.get("edit_cycles", {}), "Poprawki bez postępu w testach", "checks"
        )
    )
    lines.extend(read_summary(reads))
    observed = report["observed"]
    for key, label in (
        ("redactions_total", "Ukryte fragmenty danych"),
        ("tokens_saved", "Tokeny zaoszczędzone przez kompresję"),
    ):
        if observed[key] is not None:
            lines.append(f"{label}: {observed[key]}.")
    if (
        failures["incomplete"]
        or reads["incomplete"]
        or any(
            gap.startswith(("Sequence gap", "Input limit"))
            for gap in report["missing_evidence"]
        )
    ):
        lines.append("Zapis jest niepełny. Wyniki dotyczą tylko dostępnych kroków.")
    lines.append("Raport nie rozstrzyga, czy agent ukończył zadanie.")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    try:
        args = options(argv)
        body = summary(analyze(args), args.demo)
        if args.output is not None:
            with local(args.output).open("x", encoding="utf-8") as stream:
                stream.write(body + "\n")
        else:
            print(body)
        return 0
    except FileExistsError:
        print("Plik raportu już istnieje. Wybierz inną nazwę.", file=sys.stderr)
        return 1
    except OSError:
        print(
            "Nie można odczytać danych lub zapisać raportu. Sprawdź ścieżki.",
            file=sys.stderr,
        )
        return 1
    except (ValueError, KeyError, TypeError, RecursionError, OverflowError):
        print(
            "Sprawdź format eksportu. Jeśli zawiera wiele sesji, podaj --session ID.",
            file=sys.stderr,
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
