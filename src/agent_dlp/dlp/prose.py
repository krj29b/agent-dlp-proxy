"""Layer 4 (optional): Prose-only direct Transformers/ONNX NER without Presidio or llm-guard."""

import hashlib
import importlib
from pathlib import Path
import re
from typing import Any

from agent_dlp.dlp.policy import ProseNerConfig
from agent_dlp.dlp.provenance import ModelIdentity
from agent_dlp.dlp.types import PRIO_PROSE, Span


DEFAULT_EN_MODEL = "Isotonic/deberta-v3-base_finetuned_ai4privacy_v2"
DEFAULT_EN_REVISION = "9ea992753ab2686be4a8f64605ccc7be197ad794"
DEFAULT_PL_MODEL = "pczarnik/herbert-base-ner"
DEFAULT_PL_REVISION = "8770e1d2b8c273e4dababfaa7d30a7443005ff70"

FENCED_CODE = re.compile(r"(?m)^[ \t]*(?:```|~~~)[^\n]*\n[\s\S]*?^[ \t]*(?:```|~~~)[ \t]*$")
INLINE_CODE = re.compile(r"`[^`\n]+`")
LINE_NUMBERED_CODE = re.compile(r"(?m)^[ \t]*\d{1,5}:[ \t]")
DIFF_OR_TRACE = re.compile(r"(?m)^(?:diff --git |@@ -\d+|Traceback \(most recent call last\):|\s+File \".+\", line \d+)")
CODE_LINE_HINT = re.compile(
    r"(?:^[ \t]*(?:def |class |import |from |return |async |await |function |const |let |var |export |#include|#!/|\$|>>>|//|/\*|\* )"
    r"|=>|::|\{\s*$|\}\s*$|;\s*$)"
)
POLISH_DIACRITIC = re.compile(r"[ąćęłńóśźżĄĆĘŁŃÓŚŹŻ]")
POLISH_WORDS = re.compile(
    r"(?i:\b(?:nie|dla|przez|oraz|pracuje|mieszka|firma|adres|prosze|sprawdz|napisz|zrob|"
    r"miasto|ulica|imie|nazwisko|uzytkownik|klient|umowa|faktura|bardzo|dziekuje)\b)"
)
CODE_IDENTIFIER = re.compile(r"^(?:[a-z]+_[a-z0-9_]+|[a-z]+[A-Z][A-Za-z0-9]*|[A-Z0-9_]{3,}|[\w-]+\.[\w.-]+)$")

LABEL_MAP = {
    "FIRSTNAME": "PERSON",
    "LASTNAME": "PERSON",
    "MIDDLENAME": "PERSON",
    "FULLNAME": "PERSON",
    "PER": "PERSON",
    "PERSON": "PERSON",
    "COMPANYNAME": "ORGANIZATION",
    "COMPANY_NAME": "ORGANIZATION",
    "ORG": "ORGANIZATION",
    "ORGANIZATION": "ORGANIZATION",
    "CITY": "LOCATION",
    "STATE": "LOCATION",
    "COUNTY": "LOCATION",
    "STREET": "LOCATION",
    "LOC": "LOCATION",
    "LOCATION": "LOCATION",
}
MAX_CHUNK_TOKENS = 384


def _is_structured_blob(text: str) -> bool:
    """Return True for JSON/XML/HTML blobs, diffs, tracebacks, or line-numbered code."""
    stripped = text.lstrip()
    if stripped.startswith(("{", "[", "<?xml", "<!DOCTYPE", "<html")):
        return True
    if DIFF_OR_TRACE.search(text):
        return True
    lines = text.splitlines()
    if len(lines) >= 3:
        numbered = sum(1 for line in lines[:20] if LINE_NUMBERED_CODE.match(line))
        if numbered >= 3:
            return True
    return False


def _is_code_line(line: str) -> bool:
    """Heuristic returning True for blank lines, code syntax hints, or symbol-heavy lines."""
    stripped = line.strip()
    if not stripped:
        return True
    if CODE_LINE_HINT.search(line):
        return True
    punct = sum(1 for ch in stripped if ch in "{}[]();=<>|/\\")
    return punct >= 4 and (punct / len(stripped)) > 0.12


def _collect_line_segments(text: str, start: int, end: int) -> list[tuple[int, int]]:
    """Group contiguous non-code lines within ``text[start:end]`` into span tuples."""
    segments: list[tuple[int, int]] = []
    seg_start: int | None = None
    pos = start
    for line in text[start:end].splitlines(keepends=True):
        line_end = pos + len(line)
        if _is_code_line(line):
            if seg_start is not None:
                segments.append((seg_start, pos))
                seg_start = None
        elif seg_start is None:
            seg_start = pos
        pos = line_end
    if seg_start is not None:
        segments.append((seg_start, pos))
    return segments


def extract_prose_segments(text: str) -> list[tuple[int, int]]:
    """Return (start, end) slices of natural-language prose, excluding code and structured data."""
    if not text.strip() or _is_structured_blob(text):
        return []
    excluded = sorted(
        [(m.start(), m.end()) for m in FENCED_CODE.finditer(text)]
        + [(m.start(), m.end()) for m in INLINE_CODE.finditer(text)]
    )
    segments: list[tuple[int, int]] = []
    cursor = 0
    for ex_start, ex_end in excluded:
        if ex_start > cursor:
            segments.extend(_collect_line_segments(text, cursor, ex_start))
        cursor = max(cursor, ex_end)
    if cursor < len(text):
        segments.extend(_collect_line_segments(text, cursor, len(text)))
    return [(s, e) for s, e in segments if text[s:e].strip()]


def _has_polish_prose(segment: str) -> bool:
    """Return True if ``segment`` contains Polish diacritics or common Polish prose words."""
    return bool(POLISH_DIACRITIC.search(segment) or POLISH_WORDS.search(segment))


def _token_chunks(text: str, tokenizer, max_tokens: int = MAX_CHUNK_TOKENS) -> list[tuple[int, int]]:
    """Split text on whitespace boundaries into chunks fitting within ``max_tokens``."""
    words = list(re.finditer(r"\S+", text))
    if not words:
        return []
    chunks: list[tuple[int, int]] = []
    chunk_start = 0
    word_idx = 0
    while word_idx < len(words):
        lo, hi = word_idx, len(words)
        best = word_idx + 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            sub = text[chunk_start:words[mid - 1].end()]
            if len(tokenizer.encode(sub, add_special_tokens=True)) <= max_tokens:
                best = mid
                lo = mid
            else:
                hi = mid - 1
        end_pos = words[best - 1].end()
        chunks.append((chunk_start, end_pos))
        chunk_start = words[best].start() if best < len(words) else len(text)
        word_idx = best
    return chunks


def _optional_import(module_name: str) -> Any:
    """Import an optional ML dependency, raising a clear RuntimeError if absent."""
    try:
        return importlib.import_module(module_name)
    except ImportError as exc:
        raise RuntimeError(
            f"Optional prose NER dependency '{module_name}' is not installed. "
            "The optional prose NER profile is excluded from this release (see docs/security/dependency-audit.md)."
        ) from exc


def _load_english_pipeline(config: ProseNerConfig, *, local_files_only: bool) -> Any:
    """Load the English token-classification pipeline (ONNX Runtime or PyTorch)."""
    hf_hub = _optional_import("huggingface_hub")
    transformers = _optional_import("transformers")
    model_id = config.english_model or DEFAULT_EN_MODEL
    revision = None if config.english_model else DEFAULT_EN_REVISION
    options = {"revision": revision, "local_files_only": local_files_only}
    tokenizer = transformers.AutoTokenizer.from_pretrained(model_id, **options)
    if tokenizer.model_max_length > 512:
        tokenizer.model_max_length = 512
    model: Any
    if config.use_onnx and not config.english_model:
        ort = _optional_import("optimum.onnxruntime")
        cached = hf_hub.try_to_load_from_cache(model_id, "onnx/model.onnx", revision=revision)
        if isinstance(cached, str):
            model = ort.ORTModelForTokenClassification.from_pretrained(
                str(Path(cached).parent), file_name="model.onnx", local_files_only=local_files_only,
            )
        elif local_files_only:
            raise RuntimeError("The English ONNX prose NER model is missing from the local cache.")
        else:
            model = ort.ORTModelForTokenClassification.from_pretrained(model_id, subfolder="onnx", **options)
    else:
        model = transformers.AutoModelForTokenClassification.from_pretrained(model_id, **options)
    return transformers.pipeline("token-classification", model=model, tokenizer=tokenizer, aggregation_strategy="simple")


def _load_polish_pipeline(config: ProseNerConfig, *, local_files_only: bool) -> Any:
    """Load the Polish safetensors token-classification pipeline."""
    transformers = _optional_import("transformers")
    model_id = config.polish_model or DEFAULT_PL_MODEL
    revision = None if config.polish_model else DEFAULT_PL_REVISION
    options = {"revision": revision, "local_files_only": local_files_only}
    tokenizer = transformers.AutoTokenizer.from_pretrained(model_id, **options)
    model: Any = transformers.AutoModelForTokenClassification.from_pretrained(
        model_id, use_safetensors=True, **options,
    )
    return transformers.pipeline("token-classification", model=model, tokenizer=tokenizer, aggregation_strategy="simple")


def _span_from_pred(pred: dict, chunk: str, offset: int, threshold: float) -> Span | None:
    """Convert one NER pipeline prediction to a trimmed Span if above ``threshold``."""
    kind = LABEL_MAP.get(str(pred.get("entity_group", "")).upper())
    score = float(pred.get("score", 0.0))
    if kind is None or score < threshold:
        return None
    start = int(pred["start"])
    end = int(pred["end"])
    snippet = chunk[start:end].strip()
    if len(snippet) < 2 or not any(ch.isalpha() for ch in snippet) or CODE_IDENTIFIER.match(snippet):
        return None
    lead = len(chunk[start:end]) - len(chunk[start:end].lstrip())
    trim_start = start + lead
    return Span(offset + trim_start, offset + trim_start + len(snippet), kind, PRIO_PROSE, score)


def _artifact_digest(path: Path) -> str | None:
    try:
        if path.is_file():
            with path.open("rb") as stream:
                return hashlib.file_digest(stream, "sha256").hexdigest()
    except OSError:
        return None
    return None


def _model_identity(language: str, pipe: Any, *, onnx: bool, pinned: str | None) -> ModelIdentity:
    """Hash a known local weight file once. Never fetch metadata or export paths."""
    model = pipe.model
    revision = getattr(getattr(model, "config", None), "_commit_hash", None)
    if not isinstance(revision, str) or not re.fullmatch(r"[a-f0-9]{40}", revision):
        revision = pinned
    digest = None
    if onnx:
        path = getattr(model, "model_path", None)
        if isinstance(path, (str, Path)):
            digest = _artifact_digest(Path(path))
    elif pinned and revision == pinned:
        digest = _cached_weights(language, pinned)
    return ModelIdentity(language, "onnx" if onnx else "torch", revision, digest)


def _cached_weights(language: str, revision: str) -> str | None:
    """Only identify unambiguous single-file default models at their pinned revision."""
    hub = _optional_import("huggingface_hub")
    repo = DEFAULT_EN_MODEL if language == "en" else DEFAULT_PL_MODEL
    files = ("model.safetensors",) if language == "pl" else ("model.safetensors", "pytorch_model.bin")
    try:
        paths = [hub.try_to_load_from_cache(repo, name, revision=revision) for name in files]
    except (OSError, ValueError):
        return None
    known = [Path(path) for path in paths if isinstance(path, str)]
    return _artifact_digest(known[0]) if len(known) == 1 else None


class ProseNerScanner:
    """Optional direct-transformers NER restricted to non-code prose and PERSON/ORG/LOC."""

    def __init__(self, config: ProseNerConfig, *, local_files_only: bool = False) -> None:
        """Load configured English and Polish NER pipelines."""
        self.threshold = config.threshold
        self.english = _load_english_pipeline(config, local_files_only=local_files_only)
        self.polish = _load_polish_pipeline(config, local_files_only=local_files_only)
        self.identities: tuple[ModelIdentity, ...] = (
            _model_identity("en", self.english, onnx=config.use_onnx and not config.english_model,
                            pinned=None if config.english_model else DEFAULT_EN_REVISION),
            _model_identity("pl", self.polish, onnx=False,
                            pinned=None if config.polish_model else DEFAULT_PL_REVISION),
        )

    def _run_pipeline(self, pipe, segment: str, base_offset: int) -> list[Span]:
        """Run a token-classification pipeline over chunked prose and collect spans."""
        spans: list[Span] = []
        for ch_start, ch_end in _token_chunks(segment, pipe.tokenizer):
            chunk = segment[ch_start:ch_end]
            for pred in pipe(chunk):
                span = _span_from_pred(pred, chunk, base_offset + ch_start, self.threshold)
                if span is not None:
                    spans.append(span)
        return spans

    def scan(self, text: str) -> list[Span]:
        """Detect PERSON, ORGANIZATION, and LOCATION entities in prose-only segments."""
        spans: list[Span] = []
        for seg_start, seg_end in extract_prose_segments(text):
            segment = text[seg_start:seg_end]
            pipe = self.polish if _has_polish_prose(segment) else self.english
            spans.extend(self._run_pipeline(pipe, segment, seg_start))
        return spans
