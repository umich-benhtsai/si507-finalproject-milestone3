"""Tests for the analysis functions."""

from src.package import Package
from src.graph import DependencyGraph
from src.analysis import (
    top_by_in_degree,
    top_by_out_degree,
    top_by_downloads,
    shortest_dependency_path,
    filter_by_license,
    filter_by_min_downloads,
    search_packages,
    packages_with_vulnerabilities,
    top_by_vulnerability_count,
)


def build_demo_graph():
    """
    A mini graph for testing:
      hub <- left
      hub <- right
      hub <- middle
      middle -> tail
    So 'hub' has the highest in-degree (3),
    'middle' has out-degree 2 (depends on hub and tail),
    and 'tail' is a leaf with no incoming edges from the leaves' side.
    """
    g = DependencyGraph()
    g.add_package(Package("hub", license_name="MIT", weekly_downloads=1_000_000,
                          description="The shared utility hub."))
    g.add_package(Package("left", license_name="Apache-2.0", weekly_downloads=200))
    g.add_package(Package("right", license_name="MIT", weekly_downloads=50))
    g.add_package(Package("middle", license_name="MIT", weekly_downloads=400))
    g.add_package(Package("tail", license_name="ISC", weekly_downloads=10,
                          description="A small tail utility."))
    g.add_edge("left", "hub")
    g.add_edge("right", "hub")
    g.add_edge("middle", "hub")
    g.add_edge("middle", "tail")
    return g


def test_top_by_in_degree_ranks_hub_first():
    g = build_demo_graph()
    rows = top_by_in_degree(g, n=5)
    # 'hub' should be #1 with 3 dependents.
    assert rows[0] == ("hub", 3)


def test_top_by_out_degree_ranks_middle_first():
    g = build_demo_graph()
    rows = top_by_out_degree(g, n=5)
    # 'middle' depends on hub + tail = out-degree 2.
    assert rows[0] == ("middle", 2)


def test_top_by_downloads_ranks_hub_first():
    g = build_demo_graph()
    rows = top_by_downloads(g, n=3)
    assert rows[0] == ("hub", 1_000_000)


def test_shortest_dependency_path_finds_two_hop_chain():
    g = build_demo_graph()
    path = shortest_dependency_path(g, "middle", "hub")
    assert path == ["middle", "hub"]


def test_shortest_dependency_path_returns_none_when_no_path():
    g = build_demo_graph()
    # 'hub' has no outgoing edges -> cannot reach anyone.
    assert shortest_dependency_path(g, "hub", "tail") is None


def test_shortest_dependency_path_returns_none_for_unknown_node():
    g = build_demo_graph()
    assert shortest_dependency_path(g, "no-such-pkg", "hub") is None
    assert shortest_dependency_path(g, "hub", "no-such-pkg") is None


def test_filter_by_license_is_case_insensitive():
    g = build_demo_graph()
    matches = filter_by_license(g, "mit")  # lowercase
    names = sorted(p.name for p in matches)
    assert names == ["hub", "middle", "right"]


def test_filter_by_license_handles_missing_license():
    # Add a package with no license set; should not match an "MIT" filter.
    g = build_demo_graph()
    g.add_package(Package("nolic", license_name=""))
    matches = filter_by_license(g, "MIT")
    names = sorted(p.name for p in matches)
    assert "nolic" not in names


def test_filter_by_min_downloads_uses_threshold():
    g = build_demo_graph()
    matches = filter_by_min_downloads(g, 300)
    names = sorted(p.name for p in matches)
    # hub (1M) and middle (400) clear 300; left (200), right (50), tail (10) do not.
    assert names == ["hub", "middle"]


def test_search_packages_matches_name_substring():
    g = build_demo_graph()
    results = search_packages(g, "mid")
    assert len(results) == 1
    assert results[0].name == "middle"


def test_search_packages_matches_description_substring():
    g = build_demo_graph()
    # "tail" appears in tail's description as well as its name.
    # Search for a word only in the hub description.
    results = search_packages(g, "shared utility")
    assert len(results) == 1
    assert results[0].name == "hub"


def test_search_packages_is_case_insensitive():
    g = build_demo_graph()
    results = search_packages(g, "HUB")
    assert any(p.name == "hub" for p in results)


# ---- vulnerability overlay (OSV) ----

def build_graph_with_vulns():
    g = DependencyGraph()
    g.add_package(Package("safe", vulnerabilities=[]))
    g.add_package(Package("risky-1", vulnerabilities=[{"id": "GHSA-aaaa"}]))
    g.add_package(Package(
        "risky-3",
        vulnerabilities=[{"id": "X1"}, {"id": "X2"}, {"id": "X3"}],
    ))
    return g


def test_packages_with_vulnerabilities_excludes_safe_packages():
    g = build_graph_with_vulns()
    matches = packages_with_vulnerabilities(g)
    names = sorted(p.name for p in matches)
    assert names == ["risky-1", "risky-3"]


def test_top_by_vulnerability_count_sorts_by_count():
    g = build_graph_with_vulns()
    rows = top_by_vulnerability_count(g, n=5)
    # risky-3 has 3 vulns, risky-1 has 1, safe has 0.
    assert rows[0] == ("risky-3", 3)
    assert ("risky-1", 1) in rows
    assert ("safe", 0) in rows
