"""The capability audit must agree with the code it describes.

`docs/CAPABILITY_AUDIT.md` is the document a reader trusts to say what this framework can actually
do, and it drifted: after SQL injection and SSRF gained executors it still recorded SQLi as
``implemented_disconnected`` with "**none** (`strategies.py` `automated=False`)" as its executor
and SSRF as ``partial`` with "**no oracle**", while a row further down listed SSTI and open
redirect as ``missing`` three rows below the ones declaring them ``lab_verified``. Every one of
those claims was checkable against the code, so it is checked here instead of re-read by hand.

These tests assert consistency, not wording: a status that contradicts the registry, an automated
class with no oracle or resolver spec, and a class claimed to have no executor while one is wired
up. Prose and evidence columns are deliberately not constrained.
"""
import pathlib
import re
import unittest

from core.pipeline.strategies import STRATEGIES
from core.planner.candidates import FAMILIES
from core.validation_engine.oracles import ORACLES
from core.validation_engine.resolver import SPECS

AUDIT = pathlib.Path(__file__).resolve().parents[1] / "docs" / "CAPABILITY_AUDIT.md"

#: The audit's row title for each hypothesis category, as it appears in the §2.2 table.
ROW_TITLES = {
    "idor_bola": "BOLA / IDOR",
    "bfla": "BFLA",
    "sqli": "SQL injection",
    "xss": "Reflected XSS",
    "ssrf": "SSRF",
    "open_redirect": "Open redirect",
    "ssti": "Server-side template injection",
    "path_traversal": "Path traversal",
}

#: Oracles that no `Strategy` reaches, and the §2.2 row that has to say so. They are judged
#: only on evidence an operator or an agent hands to the validation engine, so each one is a
#: tested oracle and not a capability this framework exercises on its own.
ORPHAN_ROWS = {
    "security_header": "Security misconfiguration",
    "session_management": "Session management (cookie attributes)",
    "jwt": "JWT structure",
    "oauth2": "OAuth 2.0 authorization request",
    "oidc": "OpenID Connect / authorization server metadata",
}

#: Statuses that assert a class cannot be executed at all. An automated strategy contradicts them.
_NOT_EXECUTABLE = ("missing", "prompt_only", "implemented_disconnected")


def _rows():
    """The §2.2 vulnerability-class table, as {row title: [cells]}."""
    text = AUDIT.read_text(encoding="utf-8")
    section = text.split("### 2.2 Web / API")[1].split("### 2.3")[0]
    rows = {}
    for line in section.splitlines():
        if not line.startswith("|") or set(line) <= set("|-: "):
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        title = re.sub(r"[*`]", "", cells[0]).strip()
        if title == "Class":
            continue
        rows[title] = cells
    return rows


class CapabilityAuditTableTests(unittest.TestCase):
    def setUp(self):
        self.rows = _rows()

    def test_the_table_parses_and_every_automated_class_has_a_row(self):
        self.assertGreater(len(self.rows), 10, "the §2.2 table did not parse")
        for category, strategy in STRATEGIES.items():
            if not strategy.automated:
                continue
            with self.subTest(category=category):
                self.assertIn(category, ROW_TITLES,
                              "a new automated class must be given a row title here and a row in "
                              "docs/CAPABILITY_AUDIT.md")
                self.assertIn(ROW_TITLES[category], self.rows,
                              "docs/CAPABILITY_AUDIT.md has no §2.2 row for this class")

    def test_no_automated_class_is_recorded_as_not_executable(self):
        """The exact drift this file exists for: SQLi was `implemented_disconnected`."""
        for category, strategy in STRATEGIES.items():
            if not strategy.automated or category not in ROW_TITLES:
                continue
            status = self.rows[ROW_TITLES[category]][-1].lower()
            with self.subTest(category=category):
                for claim in _NOT_EXECUTABLE:
                    self.assertNotIn(claim, status,
                                     f"{category} has an automated executor but the audit says "
                                     f"'{claim}'")

    def test_no_automated_class_is_recorded_as_having_no_executor_or_no_oracle(self):
        for category, strategy in STRATEGIES.items():
            if not strategy.automated or category not in ROW_TITLES:
                continue
            cells = self.rows[ROW_TITLES[category]]
            executor, oracle = cells[3].lower(), cells[4].lower()
            with self.subTest(category=category):
                self.assertNotIn("**none**", executor,
                                 f"{category} is wired to an executor; the audit denies it")
                self.assertNotIn("no oracle", oracle,
                                 f"{category} resolves to the {strategy.vulnerability_class} "
                                 "oracle; the audit denies it")

    def test_a_class_the_audit_calls_missing_really_has_no_strategy(self):
        for title, cells in self.rows.items():
            if "missing" not in cells[-1].lower():
                continue
            named = {part.strip().lower() for part in title.split(",")}
            for category in STRATEGIES:
                readable = ROW_TITLES.get(category, category).lower()
                with self.subTest(row=title, category=category):
                    self.assertNotIn(readable, named,
                                     f"the audit lists '{category}' as missing, but "
                                     "core/pipeline/strategies.py declares it")


class CapabilityWiringTests(unittest.TestCase):
    """The invariants the audit's statuses rest on, checked against the registries themselves."""

    def test_every_automated_strategy_has_an_oracle_and_a_resolver_spec(self):
        for category, strategy in STRATEGIES.items():
            if not strategy.automated:
                continue
            with self.subTest(category=category):
                self.assertIn(strategy.vulnerability_class, ORACLES)
                self.assertIn(strategy.vulnerability_class, SPECS)

    def test_every_strategy_is_reachable_from_discovery(self):
        """A strategy with no planner family can never be proposed, so it is dead."""
        for category in STRATEGIES:
            with self.subTest(category=category):
                self.assertIn(category, FAMILIES,
                              "core/planner/candidates.py generates no hypothesis for this class")

    def test_every_planner_family_has_a_strategy(self):
        for category in FAMILIES:
            with self.subTest(category=category):
                self.assertIn(category, STRATEGIES,
                              "the planner proposes a class the pipeline cannot route")

    def test_an_oracle_with_no_strategy_is_declared_disconnected(self):
        """An oracle nothing reaches is real and tested, but not a capability. Say so."""
        wired = {strategy.vulnerability_class for strategy in STRATEGIES.values()}
        orphans = sorted(set(ORACLES) - wired)
        self.assertEqual(orphans, sorted(ORPHAN_ROWS),
                         "a new orphan oracle needs a row in docs/CAPABILITY_AUDIT.md §2.2 "
                         "recording that nothing reaches it")
        rows = _rows()
        for vulnerability_class, title in sorted(ORPHAN_ROWS.items()):
            with self.subTest(vulnerability_class=vulnerability_class):
                self.assertIn(title, rows, "no §2.2 row for this orphan oracle")
                self.assertIn("implemented_disconnected", rows[title][-1].lower())
                self.assertIn("none", rows[title][1].lower(),
                              "the row claims a hypothesis the planner does not generate")
