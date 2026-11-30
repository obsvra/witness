"""Synthetic-graph tests, by design: no real multi-function WhyML corpus
exists yet to exercise this against for real (see depgraph.py's module
docstring) -- this tests the traversal logic in isolation instead."""

import unittest

from witness.depgraph import build_graph, stale_dependents


class TestStaleDependents(unittest.TestCase):
    def test_chain_a_depends_on_b_depends_on_c(self):
        # A -> B -> C (A depends on B, B depends on C)
        graph = build_graph({"A": ["B"], "B": ["C"], "C": []})
        self.assertEqual(stale_dependents("C", graph), {"B", "A"})
        self.assertEqual(stale_dependents("B", graph), {"A"})
        self.assertEqual(stale_dependents("A", graph), set())

    def test_diamond(self):
        # A and B both depend on C; D depends on both A and B.
        graph = build_graph({"A": ["C"], "B": ["C"], "D": ["A", "B"], "C": []})
        self.assertEqual(stale_dependents("C", graph), {"A", "B", "D"})

    def test_unrelated_node_unaffected(self):
        graph = build_graph({"A": ["B"], "Unrelated": []})
        self.assertEqual(stale_dependents("B", graph), {"A"})
        self.assertEqual(stale_dependents("Unrelated", graph), set())

    def test_cycle_does_not_hang(self):
        """A malformed/hand-edited depends_on declaring a cycle should be
        survived, not hung on -- shouldn't occur in this project's pure-
        function style, but the traversal must not assume it can't."""
        graph = build_graph({"A": ["B"], "B": ["A"]})
        result = stale_dependents("A", graph)
        self.assertEqual(result, {"B", "A"})

    def test_changed_node_not_included_when_nothing_depends_on_it(self):
        graph = build_graph({"A": []})
        self.assertEqual(stale_dependents("A", graph), set())


if __name__ == "__main__":
    unittest.main()
