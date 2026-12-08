"""Mandatory test 18: evidence is validated independently, and provenance is real.

These run against a migrated engagement, the real discovery bus and the real Evidence Vault.
Nothing about the judgement is mocked: the verdict ladder is deterministic and no model is
consulted, so what these assert is the framework's own rule, not a stand-in for it.
"""
from __future__ import annotations

import json
import sqlite3
import unittest

from core.agents.session import AgentSessionStore
from core.evidence import EvidenceVault
from core.intelligence.bus import DiscoveryBus, DiscoveryError
from core.validation_engine.corroboration import (CorroborationError,
                                                  HypothesisAdjudicator)
from tests.scheduler_lab import EngagementLab


class AdjudicationTests(unittest.TestCase):

    def setUp(self):
        self.lab = EngagementLab(engagement_id="eng-adjudicate")
        self.addCleanup(self.lab.close)
        self.lab.approve()
        self.store = self.lab.workflow.store
        self.connection = self.store.connection
        self.bus = DiscoveryBus(self.connection, self.lab.engagement_id)
        self.vault = EvidenceVault(self.store, self.lab.root)
        self.sessions = AgentSessionStore(self.connection, self.lab.engagement_id)
        self.judge = HypothesisAdjudicator(self.connection, self.lab.engagement_id,
                                           vault=self.vault)

    # -- helpers ------------------------------------------------------------------------
    def _session(self, agent, *, provider="scripted", model="scripted-1"):
        session_id = self.sessions.create(agent=agent, task_id=None,
                                          worker_id="worker-" + agent)
        self.sessions.set_provenance(session_id, provider=provider, model=model)
        return session_id

    def _evidence(self, captured_by, content=b"HTTP/1.1 200 OK\r\n\r\nid=2 belongs to tenant 1"):
        return self.vault.capture(self.lab.engagement_id, "http_response", "response.txt",
                                  content, captured_by)["evidence_id"]

    def _hypothesis(self, *, agent="vulnerability-agent", key="idor-on-orders",
                    session_id=None):
        return self.bus.publish(
            kind="hypothesis", key=key, asset="app.example.test", published_by=agent,
            session_id=session_id, payload={"claim": "orders accept another tenant's id"},
            confidence=0.5, trust="inferred")

    def _support(self, *, agent, key="idor-on-orders", session_id=None, refs=(),
                 kind="evidence"):
        return self.bus.publish(
            kind=kind, key=key + "/" + agent, asset="app.example.test", published_by=agent,
            session_id=session_id, payload={"supports" if kind == "evidence" else "refutes": key},
            evidence_refs=list(refs), confidence=0.9, trust="observed")

    # -- the ladder ---------------------------------------------------------------------
    def test_an_independent_specialist_with_verified_evidence_confirms(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent", model="scripted-2")
        self._hypothesis(session_id=proposer)
        self._support(agent="exploit-validation-agent", session_id=validator,
                      refs=[self._evidence("exploit-validation-agent")])

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "confirmed")
        self.assertTrue(record["independent"])
        self.assertTrue(record["evidence_verified"])
        self.assertEqual(record["proposed_by"], "vulnerability-agent")
        self.assertEqual(record["corroborated_by"], "exploit-validation-agent")

    def test_an_agent_cannot_confirm_its_own_hypothesis(self):
        """The contract's rule 9, enforced on bus data rather than described in a prompt."""
        proposer = self._session("vulnerability-agent")
        self._hypothesis(session_id=proposer)
        # Same agent, same session, real verified evidence — the strongest self-support possible.
        self._support(agent="vulnerability-agent", session_id=proposer,
                      refs=[self._evidence("vulnerability-agent")])

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "likely")
        self.assertFalse(record["independent"])
        self.assertIn("independent validation is still required", record["reason"])

    def test_a_second_task_of_the_same_agent_is_not_independent(self):
        """Two tasks are not two voices: independence is per agent, not per task."""
        first = self._session("vulnerability-agent")
        second = self._session("vulnerability-agent")
        self._hypothesis(session_id=first)
        self._support(agent="vulnerability-agent", session_id=second,
                      refs=[self._evidence("vulnerability-agent")])

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "likely")
        self.assertFalse(record["independent"])

    def test_corroboration_without_evidence_is_only_likely(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer)
        self._support(agent="exploit-validation-agent", session_id=validator)

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "likely")
        self.assertTrue(record["independent"])
        self.assertFalse(record["evidence_verified"])

    def test_an_uncorroborated_hypothesis_is_inconclusive(self):
        self._hypothesis(session_id=self._session("vulnerability-agent"))
        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "inconclusive")
        self.assertIsNone(record["corroborated_by"])

    def test_an_independent_refutation_with_evidence_rejects(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer)
        self._support(agent="exploit-validation-agent", session_id=validator, kind="refutation",
                      refs=[self._evidence("exploit-validation-agent", b"HTTP/1.1 403 Forbidden")])

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "rejected")
        self.assertIn("refuted", record["reason"])

    def test_a_refutation_outranks_a_corroboration(self):
        """A confirmed finding must not survive verified independent contradiction."""
        proposer = self._session("vulnerability-agent")
        supporter = self._session("api-security-agent")
        refuter = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer)
        self._support(agent="api-security-agent", session_id=supporter,
                      refs=[self._evidence("api-security-agent")])
        self._support(agent="exploit-validation-agent", session_id=refuter, kind="refutation",
                      refs=[self._evidence("exploit-validation-agent", b"HTTP/1.1 403 Forbidden")])

        self.assertEqual(self.judge.adjudicate("idor-on-orders")["verdict"], "rejected")

    # -- provenance and integrity -------------------------------------------------------
    def test_the_verdict_carries_the_agent_model_and_task_that_produced_it(self):
        task_id = self.connection.execute(
            "SELECT task_id FROM tasks WHERE engagement_id=?",
            (self.lab.engagement_id,)).fetchone()
        proposer = self.sessions.create(agent="vulnerability-agent",
                                        task_id=task_id["task_id"] if task_id else None,
                                        worker_id="w1")
        self.sessions.set_provenance(proposer, provider="claude-code-cli", model="opus-x")
        validator = self._session("exploit-validation-agent", provider="scripted",
                                  model="scripted-9")
        self._hypothesis(session_id=proposer)
        self._support(agent="exploit-validation-agent", session_id=validator,
                      refs=[self._evidence("exploit-validation-agent")])

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["proposer_provider"], "claude-code-cli")
        self.assertEqual(record["proposer_model"], "opus-x")
        self.assertEqual(record["corroborator_model"], "scripted-9")
        self.assertEqual(record["proposer_session_id"], proposer)
        # The originating task is on the record, not inferred later.
        self.assertEqual(record["provenance"]["proposer"]["session_id"], proposer)
        self.assertTrue(record["provenance"]["supports"][0]["evidence_hashes"])

    def test_a_persisted_adjudication_verifies_and_tampering_breaks_it(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer)
        self._support(agent="exploit-validation-agent", session_id=validator,
                      refs=[self._evidence("exploit-validation-agent")])
        record = self.judge.adjudicate("idor-on-orders")

        self.assertTrue(self.judge.verify(record["adjudication_id"]))
        self.connection.execute(
            "UPDATE hypothesis_adjudications SET verdict='confirmed', reason='edited' "
            "WHERE adjudication_id=?", (record["adjudication_id"],))
        self.connection.commit()
        self.assertFalse(self.judge.verify(record["adjudication_id"]),
                         "an edited verdict still passed its integrity check")

    def test_evidence_that_does_not_exist_cannot_back_a_corroboration(self):
        """Fabricated provenance is refused at publish time, before any verdict exists."""
        self._hypothesis(session_id=self._session("vulnerability-agent"))
        with self.assertRaises(DiscoveryError) as caught:
            self._support(agent="exploit-validation-agent", refs=["ev-does-not-exist"])
        self.assertIn("Unknown or cross-engagement evidence reference", str(caught.exception))

    def test_evidence_whose_bytes_changed_is_not_verified(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer)
        evidence_id = self._evidence("exploit-validation-agent")
        self._support(agent="exploit-validation-agent", session_id=validator,
                      refs=[evidence_id])
        row = self.connection.execute(
            "SELECT local_path FROM evidence WHERE evidence_id=?", (evidence_id,)).fetchone()
        (self.lab.root / row["local_path"]).write_bytes(b"HTTP/1.1 200 OK\r\n\r\nrewritten")

        record = self.judge.adjudicate("idor-on-orders")
        self.assertEqual(record["verdict"], "likely",
                         "evidence whose digest no longer matches was treated as verified")
        self.assertFalse(record["evidence_verified"])

    def test_a_hypothesis_nobody_published_cannot_be_adjudicated(self):
        with self.assertRaises(CorroborationError):
            self.judge.adjudicate("never-published")

    def test_the_summary_counts_the_latest_verdict_per_hypothesis(self):
        proposer = self._session("vulnerability-agent")
        validator = self._session("exploit-validation-agent")
        self._hypothesis(session_id=proposer, key="idor-on-orders")
        self._hypothesis(session_id=proposer, key="open-redirect-on-login")
        self._support(agent="exploit-validation-agent", session_id=validator,
                      key="idor-on-orders", refs=[self._evidence("exploit-validation-agent")])

        records = self.judge.adjudicate_all()
        self.assertEqual({record["hypothesis_key"] for record in records},
                         {"idor-on-orders", "open-redirect-on-login"})
        summary = self.judge.summary()
        self.assertEqual(summary["hypotheses"], 2)
        self.assertEqual(summary["by_verdict"]["confirmed"], 1)
        self.assertEqual(summary["by_verdict"]["inconclusive"], 1)


if __name__ == "__main__":
    unittest.main()
