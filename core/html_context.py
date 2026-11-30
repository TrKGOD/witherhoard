"""Where a reflected probe landed in an HTML response, and whether it changed the structure.

This module exists because *"the marker came back in the body"* is not evidence of anything. A
reflected-XSS claim needs to distinguish three different facts, and only the third is close to
proof:

1. the probe was echoed somewhere (almost every application echoes input somewhere);
2. the probe was echoed into a sink where markup *would* be dangerous (a lead, not a result);
3. the probe **changed the parsed structure of the document** -- the response now contains an
   element or an attribute that only the probe could have put there.

Fact 3 is the one this module can establish deterministically, because an HTML tag name and an
attribute name are never entity-decoded: if the parser reports an element named after a unique
probe marker, the probe's ``<`` really did survive as markup. Facts 1 and 2 are reported as
leads, with the sink named, so the next cycle can pick a context-appropriate payload.

Even fact 3 is markup injection, not script *execution* -- a Content-Security-Policy may still
stop the injected markup from running. Deciding what each fact is worth is the oracle's job
(:func:`core.validation_engine.oracles.reflected_input`); this module only reports.

Three behaviours of :mod:`html.parser` are load-bearing here and were verified against the real
parser's event stream (``tests/test_html_context.py``) rather than assumed:

* **Attribute values are entity-decoded whatever ``convert_charrefs`` says.** ``value="&lt;x&gt;"``
  and ``value="<x>"`` both arrive as ``("value", "<x>")``, so a correctly-escaped attribute is
  indistinguishable from a raw one in ``attrs``. Only ``get_starttag_text()`` keeps the source.
* **Tag names and attribute names are never entity-decoded**, which is what makes the structural
  signal sound. They are, however, lower-cased, so markers must be lower-case.
* **``script``/``style`` content is raw text** (``&quot;`` stays literal, and entity-escaping is
  therefore not a defence there), while ``textarea``/``title`` content *is* decoded.
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from html.parser import HTMLParser

# Contexts a probe can land in. None of them is "executable": that is not a property of a
# location, it is a property of what the application let the probe do once it got there.
HTML_TEXT = "html_text"
HTML_ATTRIBUTE = "html_attribute"
HTML_COMMENT = "html_comment"
SCRIPT = "script"
STYLE = "style"
RCDATA = "rcdata"              # textarea / title: entity-decoded, so raw source is needed
TAG_SOURCE = "tag_source"      # inside a tag, but not resolvable to a name or a value
DECLARATION = "declaration"    # doctype / processing instruction
UNKNOWN = "unknown"

INJECTED_ELEMENT = "injected_element"
INJECTED_ATTRIBUTE = "injected_attribute"

# Raw text elements per the HTML spec: their content is not entity-decoded.
_RAW_TEXT = frozenset({"script", "style"})
# Escapable raw text ("RCDATA"): content IS entity-decoded, so `attrs`-style traps apply.
_RCDATA = frozenset({"textarea", "title"})
# Void elements never receive an end tag; leaving them on the stack would misname later parents.
_VOID = frozenset({"area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta",
                   "param", "source", "track", "wbr"})
# Entity references that neutralise a markup breakout, by the character they stand for.
_NEUTRALISING = frozenset({"lt", "gt", "quot", "apos", "amp", "#60", "#62", "#34", "#39", "#38",
                           "#x3c", "#x3e", "#x22", "#x27", "#x26"})

MAX_BODY_CHARS = 2_000_000


@dataclass(frozen=True)
class Occurrence:
    """One place the marker was found, with the sink named."""
    context: str
    detail: str = ""              # element, or "element@attribute"
    raw_source: str = ""          # the source the parser saw, where it is available
    neutralised: bool = False     # the probe's markup characters arrived as entity references


@dataclass(frozen=True)
class StructuralInjection:
    """A node or attribute in the parsed document that only the probe could have created."""
    kind: str
    name: str
    element: str = ""
    raw_source: str = ""


@dataclass(frozen=True)
class ReflectionReport:
    marker: str
    occurrences: tuple = ()
    injections: tuple = ()
    truncated: bool = False
    parse_error: str = ""

    @property
    def reflected(self) -> bool:
        return bool(self.occurrences) or bool(self.injections)

    @property
    def structural_injection(self) -> bool:
        """The probe changed the document's structure -- markup injection is established."""
        return bool(self.injections)

    @property
    def contexts(self) -> tuple:
        return tuple(sorted({item.context for item in self.occurrences}))

    @property
    def fully_neutralised(self) -> bool:
        """Every occurrence arrived entity-encoded and nothing structural got through."""
        return (not self.structural_injection and bool(self.occurrences)
                and all(item.neutralised for item in self.occurrences))

    def as_dict(self) -> dict:
        return {
            "marker": self.marker, "reflected": self.reflected,
            "structural_injection": self.structural_injection,
            "fully_neutralised": self.fully_neutralised,
            "contexts": list(self.contexts), "truncated": self.truncated,
            "parse_error": self.parse_error,
            "occurrences": [{"context": o.context, "detail": o.detail,
                             "neutralised": o.neutralised} for o in self.occurrences],
            "injections": [{"kind": i.kind, "name": i.name, "element": i.element,
                            "raw_source": i.raw_source[:200]} for i in self.injections],
        }


class _ReflectionParser(HTMLParser):
    """Records every place ``marker`` appears, and every structure it created.

    ``convert_charrefs=False`` is required: it is the only way to see that the ``<`` around a
    reflected marker arrived as ``&lt;`` instead of as markup.
    """

    def __init__(self, marker: str):
        super().__init__(convert_charrefs=False)
        self.marker = marker
        self.occurrences: list = []
        self.injections: list = []
        self._open: list = []            # element stack
        self._run_entities: set = set()  # entity refs seen in the current text run
        self._run_hits: list = []        # text occurrences pending the end of the run

    # -- text runs ---------------------------------------------------------------------------
    def _element(self) -> str:
        return self._open[-1] if self._open else ""

    def _text_context(self) -> str:
        element = self._element()
        if element in _RAW_TEXT:
            return SCRIPT if element == "script" else STYLE
        if element in _RCDATA:
            return RCDATA
        return HTML_TEXT

    def _flush_run(self):
        """A text run ended: only now is it known whether entity references bracketed it."""
        neutralised = bool(self._run_entities & _NEUTRALISING)
        for context, detail, raw in self._run_hits:
            # Inside script/style nothing is entity-decoded, so an entity reference there is
            # literal text and never evidence that the probe was neutralised.
            encoded = neutralised and context not in (SCRIPT, STYLE)
            self.occurrences.append(Occurrence(context, detail, raw, encoded))
        self._run_hits = []
        self._run_entities = set()

    # -- events ------------------------------------------------------------------------------
    def handle_data(self, data):
        if self.marker in data:
            self._run_hits.append((self._text_context(), self._element(), data))

    def handle_entityref(self, name):
        self._run_entities.add(name.lower())

    def handle_charref(self, name):
        self._run_entities.add("#" + name.lower().lstrip("#"))

    def handle_comment(self, data):
        self._flush_run()
        if self.marker in data:
            self.occurrences.append(Occurrence(HTML_COMMENT, self._element(), data))

    def handle_decl(self, decl):
        self._flush_run()
        if self.marker in decl:
            self.occurrences.append(Occurrence(DECLARATION, self._element(), decl))

    def handle_pi(self, data):
        self.handle_decl(data)

    def unknown_decl(self, data):
        self.handle_decl(data)

    def handle_starttag(self, tag, attrs):
        self._record_tag(tag, attrs)
        if tag not in _VOID:
            self._open.append(tag)

    def handle_startendtag(self, tag, attrs):
        self._record_tag(tag, attrs)

    def handle_endtag(self, tag):
        self._flush_run()
        if self.marker in tag:
            # A closing tag named after the marker is the other half of an injected element.
            self._note_injection(INJECTED_ELEMENT, tag, "", "</" + tag + ">")
        # Only unwind to a tag that is actually open. Popping unconditionally would let one stray
        # end tag -- which malformed, and deliberately malformed, markup supplies freely -- clear
        # the whole stack and lose the enclosing context for everything that follows.
        if tag in self._open:
            while self._open:
                if self._open.pop() == tag:
                    break

    # -- tag analysis ------------------------------------------------------------------------
    def _note_injection(self, kind, name, element, raw):
        if not any(i.kind == kind and i.name == name for i in self.injections):
            self.injections.append(StructuralInjection(kind, name, element, raw or ""))

    def _record_tag(self, tag, attrs):
        self._flush_run()
        source = self.get_starttag_text() or ""
        parent = self._element()
        # A tag name carrying the marker can only exist if the probe's `<` survived as markup.
        # Tag names are never entity-decoded, so this is sound.
        if self.marker in tag:
            self._note_injection(INJECTED_ELEMENT, tag, parent, source)
            return
        matched = False
        for name, value in attrs:
            lowered = (name or "").lower()
            if self.marker in lowered:
                # An attribute NAME carrying the marker means the probe broke out of the value
                # and started a new attribute. Attribute names are not entity-decoded either.
                self._note_injection(INJECTED_ATTRIBUTE, lowered, tag, source)
                matched = True
                continue
            if value is not None and self.marker in value:
                # VALUES are entity-decoded whatever convert_charrefs says, so `attrs` cannot tell
                # `value="&lt;m&gt;"` from `value="<m>"`. The raw tag source can: if the DECODED
                # value is not in the source verbatim, the source must have spelled it with entity
                # references, so the probe's markup characters were encoded. Asking whether the
                # marker itself is in the source would prove nothing -- a marker is alphanumeric
                # and so is always present literally, encoded or not.
                self.occurrences.append(Occurrence(
                    HTML_ATTRIBUTE, f"{tag}@{lowered}", source, neutralised=value not in source))
                matched = True
        if not matched and self.marker in source:
            self.occurrences.append(Occurrence(TAG_SOURCE, tag, source))


PROBE_SUFFIX = "-probe"


def new_probe(nonce: str | None = None) -> dict:
    """A benign markup probe: a unique marker, and the payload that would inject an inert element.

    The payload closes a quoted attribute value and its tag, then opens an element named after the
    marker, so one probe covers both the HTML-text and the quoted-attribute sink. An *unknown*
    element is inert -- a browser creates an ``HTMLUnknownElement``, which runs no script, fires no
    handler and issues no request -- so the probe establishes whether markup survives **without
    attempting execution**. That is the whole point: this framework must not fire a payload to find
    out whether a payload fires.

    The marker is lower-case alphanumeric so it survives tag-name parsing and :func:`analyze` will
    recognise it inside an element or attribute name.
    """
    marker = "wh" + (nonce or uuid.uuid4().hex)[:10].lower()
    return {"marker": marker, "payload": '"><' + marker + PROBE_SUFFIX + ">",
            "injected_element": marker + PROBE_SUFFIX}


def analyze(body, marker: str, *, max_chars: int = MAX_BODY_CHARS) -> ReflectionReport:
    """Report where ``marker`` was reflected in ``body`` and what structure it created.

    ``marker`` must be lower-case and contain no markup characters: the parser lower-cases tag
    and attribute names, and the marker has to be recognisable *inside* a name for the structural
    signal to work. A marker that cannot satisfy that is refused rather than silently weakened.
    """
    marker = str(marker or "").strip()
    if not marker:
        raise ValueError("a reflection probe needs a unique marker")
    if marker != marker.lower():
        raise ValueError("the marker must be lower-case: the HTML parser lower-cases names")
    if any(char in marker for char in "<>\"'&= \t\r\n/"):
        raise ValueError("the marker must not contain markup characters or whitespace")
    text = body if isinstance(body, str) else bytes(body or b"").decode("utf-8", "replace")
    truncated = len(text) > max_chars
    parser = _ReflectionParser(marker)
    error = ""
    try:
        parser.feed(text[:max_chars])
        parser.close()
    except Exception as exc:                       # noqa: BLE001 - a hostile body must not crash analysis
        error = type(exc).__name__
    parser._flush_run()
    return ReflectionReport(marker=marker, occurrences=tuple(parser.occurrences),
                            injections=tuple(parser.injections), truncated=truncated,
                            parse_error=error)
