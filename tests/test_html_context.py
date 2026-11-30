"""Reflection analysis: where a probe landed, and whether it changed the document's structure.

The point of these tests is the separation the module exists to enforce: *echoed* is not
*injected*. A marker appearing in the body -- even in a script, even in an attribute -- proves
only that the application echoes input. Only a tag or attribute **name** carrying the marker
proves the probe's markup survived, because those are the two things an HTML parser never
entity-decodes.

``ParserAssumptionTests`` pins the three :mod:`html.parser` behaviours the module is built on,
against the real parser. If a future Python changes one of them, those tests fail here rather
than the module silently reporting a false injection.
"""
import unittest
from html.parser import HTMLParser

from core.html_context import (DECLARATION, HTML_ATTRIBUTE, HTML_COMMENT, HTML_TEXT,
                               INJECTED_ATTRIBUTE, INJECTED_ELEMENT, RCDATA, SCRIPT, STYLE,
                               TAG_SOURCE, analyze)

M = "wh7f2a91"


class ParserAssumptionTests(unittest.TestCase):
    """The stdlib behaviours core/html_context.py depends on, verified not assumed."""

    @staticmethod
    def _events(markup, convert_charrefs):
        seen = []

        class Recorder(HTMLParser):
            def handle_starttag(self, tag, attrs):
                seen.append(("start", tag, attrs, self.get_starttag_text()))

            def handle_data(self, data):
                seen.append(("data", data))

            def handle_entityref(self, name):
                seen.append(("entityref", name))

        parser = Recorder(convert_charrefs=convert_charrefs)
        parser.feed(markup)
        parser.close()
        return seen

    def test_attribute_values_are_entity_decoded_whatever_convert_charrefs_says(self):
        """The trap this module exists to avoid: an escaped attribute looks raw in ``attrs``."""
        for convert in (True, False):
            escaped = self._events('<input value="&lt;x&gt;">', convert)
            raw = self._events('<input value="<x>">', convert)
            self.assertEqual(escaped[0][2], [("value", "<x>")])
            self.assertEqual(escaped[0][2], raw[0][2],
                             "attrs cannot distinguish an escaped attribute from a raw one")
            # ...but the raw source can, which is why the module keeps it.
            self.assertNotEqual(escaped[0][3], raw[0][3])

    def test_tag_and_attribute_names_are_never_entity_decoded(self):
        self.assertEqual(self._events("<wh-x>", False)[0][1], "wh-x")
        self.assertEqual(self._events('<input onwh-x=y>', False)[0][2], [("onwh-x", "y")])
        # `&lt;wh-x&gt;` must NOT produce a tag; it produces entity references.
        self.assertEqual([e[0] for e in self._events("&lt;wh-x&gt;", False)],
                         ["entityref", "data", "entityref"])

    def test_script_content_is_raw_text_but_rcdata_is_decoded(self):
        script = self._events('<script>a="&quot;"</script>', False)
        self.assertIn(("data", 'a="&quot;"'), script)       # entity stays literal in script
        title = self._events("<title>&lt;x&gt;</title>", False)
        self.assertEqual([e[0] for e in title if e[0] != "start"],
                         ["entityref", "data", "entityref"])


class EchoIsNotInjectionTests(unittest.TestCase):
    """§7.1: body text, attributes and JavaScript strings are not proof of execution."""

    def test_plain_text_echo_is_reflected_but_not_structural(self):
        report = analyze(f"<p>Results for {M}</p>", M)
        self.assertTrue(report.reflected)
        self.assertFalse(report.structural_injection,
                         "an echoed marker in body text must never read as markup injection")
        self.assertEqual(report.contexts, (HTML_TEXT,))

    def test_attribute_value_echo_is_reflected_but_not_structural(self):
        report = analyze(f'<input name="q" value="{M}">', M)
        self.assertTrue(report.reflected)
        self.assertFalse(report.structural_injection)
        self.assertEqual(report.contexts, (HTML_ATTRIBUTE,))
        self.assertEqual(report.occurrences[0].detail, "input@value")

    def test_javascript_string_echo_is_reflected_but_not_structural(self):
        report = analyze(f'<script>var q = "{M}";</script>', M)
        self.assertTrue(report.reflected)
        self.assertFalse(report.structural_injection,
                         "a marker inside a JS string is not proof it can execute")
        self.assertEqual(report.contexts, (SCRIPT,))

    def test_an_escaped_markup_probe_is_reported_as_neutralised(self):
        report = analyze(f"<p>&lt;{M}&gt;</p>", M)
        self.assertTrue(report.reflected)
        self.assertFalse(report.structural_injection)
        self.assertTrue(report.fully_neutralised)

    def test_an_escaped_attribute_probe_is_reported_as_neutralised_from_the_raw_source(self):
        report = analyze(f'<input value="&quot;&gt;&lt;{M}&gt;">', M)
        self.assertFalse(report.structural_injection)
        self.assertTrue(report.fully_neutralised,
                        "the raw tag source shows the breakout characters were escaped")

    def test_an_entity_inside_script_does_not_count_as_neutralising(self):
        """Script content is raw text: `&quot;` there is literal, not a defence."""
        report = analyze(f'<script>var a = "&quot;"; var q = "{M}";</script>', M)
        self.assertFalse(report.fully_neutralised)


class StructuralInjectionTests(unittest.TestCase):
    """What *does* establish markup injection, deterministically."""

    def test_an_injected_element_is_structural(self):
        report = analyze(f"<p>Results for <{M}-x></p>", M)
        self.assertTrue(report.structural_injection)
        self.assertEqual(report.injections[0].kind, INJECTED_ELEMENT)
        self.assertEqual(report.injections[0].name, f"{M}-x")
        self.assertFalse(report.fully_neutralised)

    def test_an_injected_attribute_is_structural(self):
        report = analyze(f'<input value="" {M}-on=y>', M)
        self.assertTrue(report.structural_injection)
        self.assertEqual(report.injections[0].kind, INJECTED_ATTRIBUTE)
        self.assertEqual(report.injections[0].element, "input")

    def test_a_valueless_injected_attribute_is_structural(self):
        report = analyze(f'<input value="a" {M}-on>', M)
        self.assertTrue(report.structural_injection)

    def test_a_self_closing_injected_element_is_structural(self):
        report = analyze(f'<p><{M}-x a="1"/></p>', M)
        self.assertTrue(report.structural_injection)

    def test_a_script_breakout_is_structural(self):
        """`</script>` in any case terminates script data, so the injected tag is a real node."""
        report = analyze(f'<script>var a = "x</scRIpt><{M}-x>";</script>', M)
        self.assertTrue(report.structural_injection)
        self.assertEqual(report.injections[0].name, f"{M}-x")

    def test_an_injected_closing_tag_is_structural(self):
        report = analyze(f"<p>a</{M}-x></p>", M)
        self.assertTrue(report.structural_injection)
        self.assertEqual(report.injections[0].kind, INJECTED_ELEMENT)

    def test_injections_are_deduplicated_by_kind_and_name(self):
        report = analyze(f"<{M}-x></{M}-x><{M}-x>", M)
        self.assertEqual(len(report.injections), 1)

    def test_structural_injection_survives_alongside_a_harmless_echo(self):
        report = analyze(f'<input value="{M}"><p><{M}-x></p>', M)
        self.assertTrue(report.structural_injection)
        self.assertIn(HTML_ATTRIBUTE, report.contexts)


class SinkContextTests(unittest.TestCase):
    """Naming the sink is a lead for the next cycle, never a disposition."""

    def test_each_sink_is_named(self):
        for markup, expected in (
            (f"<p>{M}</p>", HTML_TEXT),
            (f'<a href="/x?q={M}">t</a>', HTML_ATTRIBUTE),
            (f"<script>q={M}</script>", SCRIPT),
            (f'<style>a{{content:"{M}"}}</style>', STYLE),
            (f"<textarea>{M}</textarea>", RCDATA),
            (f"<title>{M}</title>", RCDATA),
            (f"<!-- {M} -->", HTML_COMMENT),
            (f"<!DOCTYPE {M}>", DECLARATION),
        ):
            with self.subTest(sink=expected):
                self.assertEqual(analyze(markup, M).contexts, (expected,))

    def test_a_void_element_does_not_capture_later_text(self):
        report = analyze(f"<div><input value='a'>{M}</div>", M)
        self.assertEqual(report.contexts, (HTML_TEXT,))
        self.assertEqual(report.occurrences[0].detail, "div",
                         "a void element must be popped, or the parent is misnamed")

    def test_text_after_a_closed_script_is_html_text_again(self):
        report = analyze(f"<script>var a=1;</script><p>{M}</p>", M)
        self.assertEqual(report.contexts, (HTML_TEXT,))

    def test_a_stray_end_tag_does_not_discard_the_enclosing_context(self):
        """Popping the stack unconditionally let one unmatched end tag -- which malformed markup
        supplies freely -- clear every open element and misreport everything after it."""
        report = analyze(f"<textarea></span>{M}</textarea>", M)
        self.assertEqual(report.contexts, (RCDATA,))
        nested = analyze(f"<div><p>x</span>{M}</p></div>", M)
        self.assertEqual(nested.occurrences[0].detail, "p")

    def test_a_marker_only_in_the_tag_source_is_reported_conservatively(self):
        """An *unterminated* tag is implementation-defined: whether `html.parser` flushes the
        incomplete buffer as data at `close()` varies by Python version and platform (it reports
        `tag_source` on CPython 3.13/Linux and `html_text` on 3.11/Windows). The guaranteed
        invariant -- the only one this module may rely on -- is that a marker which never became a
        tag or attribute NAME is never a structural injection."""
        report = analyze(f"<input {M}", M)
        self.assertFalse(report.structural_injection)
        self.assertEqual(report.injections, ())
        for occurrence in report.occurrences:
            self.assertIn(occurrence.context, (TAG_SOURCE, HTML_TEXT))

    def test_a_marker_inside_a_terminated_tag_is_attributed_to_the_attribute(self):
        """The deterministic counterpart to the test above: a well-formed tag is unambiguous."""
        report = analyze(f'<input value="{M}">', M)
        self.assertEqual(report.contexts, (HTML_ATTRIBUTE,))
        self.assertEqual(report.occurrences[0].detail, "input@value")


class RobustnessTests(unittest.TestCase):
    def test_absent_marker_is_not_reflected(self):
        report = analyze("<p>nothing here</p>", M)
        self.assertFalse(report.reflected)
        self.assertFalse(report.structural_injection)
        self.assertFalse(report.fully_neutralised)

    def test_a_marker_must_be_usable_inside_a_name(self):
        for bad in ("", "   ", "WH7F2A91", "<wh7f2a91>", "wh 7f2a91", "wh=7f", "wh/7f", 'wh"7f'):
            with self.subTest(marker=bad):
                with self.assertRaises(ValueError):
                    analyze("<p>x</p>", bad)

    def test_bytes_bodies_and_invalid_utf8_are_tolerated(self):
        report = analyze(b"<p>" + M.encode() + b"\xff\xfe</p>", M)
        self.assertTrue(report.reflected)
        self.assertEqual(report.contexts, (HTML_TEXT,))

    def test_a_truncated_body_is_flagged(self):
        report = analyze("<p>" + M + "</p>" + "x" * 50, M, max_chars=12)
        self.assertTrue(report.truncated)

    def test_a_hostile_body_never_raises(self):
        for markup in ("<" * 5000, "<<<>>>" + M, "<p" + M, "<!--" + M, "<![CDATA[" + M + "]]>",
                       "<p>" + M + "</p" * 2000, "<a href=" + M, "</>" + M):
            with self.subTest(markup=markup[:24]):
                analyze(markup, M)          # must not raise

    def test_the_report_serialises_for_the_validation_record(self):
        payload = analyze(f"<p><{M}-x></p>", M).as_dict()
        self.assertTrue(payload["structural_injection"])
        self.assertEqual(payload["injections"][0]["name"], f"{M}-x")
        self.assertIn("contexts", payload)


if __name__ == "__main__":
    unittest.main()
