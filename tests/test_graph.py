"""Tests for DependencyGraph."""

import networkx as nx

from src.package import Package
from src.graph import DependencyGraph


def make_chain_graph():
    """Helper: build a -> b -> c chain for tests."""
    g = DependencyGraph()
    g.add_package(Package("a"))
    g.add_package(Package("b"))
    g.add_package(Package("c"))
    g.add_edge("a", "b")
    g.add_edge("b", "c")
    return g


def test_add_package_creates_empty_edge_sets():
    g = DependencyGraph()
    g.add_package(Package("foo"))
    assert g.has_package("foo")
    assert g.dependencies_of("foo") == []
    assert g.dependents_of("foo") == []


def test_add_edge_updates_both_directions():
    g = make_chain_graph()
    # a depends on b
    assert "b" in g.dependencies_of("a")
    # so b is a dependent of a
    assert "a" in g.dependents_of("b")


def test_in_and_out_degree_counts():
    g = make_chain_graph()
    assert g.out_degree("a") == 1
    assert g.in_degree("a") == 0
    assert g.in_degree("b") == 1
    assert g.out_degree("b") == 1
    assert g.in_degree("c") == 1
    assert g.out_degree("c") == 0


def test_size_returns_node_and_edge_counts():
    g = make_chain_graph()
    nodes, edges = g.size()
    assert nodes == 3
    assert edges == 2


def test_add_edge_to_unknown_target_still_creates_edge():
    # The crawler may add an edge to a dep we have not fetched yet.
    # The graph should still record the edge (and create a stub key
    # for the unknown target) so we don't lose the relationship.
    g = DependencyGraph()
    g.add_package(Package("a"))
    g.add_edge("a", "uncrawled-dep")
    assert "uncrawled-dep" in g.dependencies_of("a")
    # But uncrawled-dep is not a real Package node yet.
    assert g.get_package("uncrawled-dep") is None


def test_dependencies_of_returns_sorted_list():
    # Sorted output makes display + tests deterministic.
    g = DependencyGraph()
    g.add_package(Package("a"))
    g.add_edge("a", "z")
    g.add_edge("a", "m")
    g.add_edge("a", "b")
    assert g.dependencies_of("a") == ["b", "m", "z"]


def test_to_networkx_preserves_nodes_and_edges():
    g = make_chain_graph()
    nxg = g.to_networkx()
    assert isinstance(nxg, nx.DiGraph)
    assert set(nxg.nodes) == {"a", "b", "c"}
    assert set(nxg.edges) == {("a", "b"), ("b", "c")}
