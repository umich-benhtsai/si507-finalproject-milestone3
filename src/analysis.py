"""Analysis functions over a DependencyGraph."""

import networkx as nx


def _by_second(pair):
    return pair[1]


def top_by_in_degree(graph, n=10):
    """Packages with the most dependents in the graph."""
    counts = []
    seen = set()
    for name in graph.all_package_names():
        counts.append((name, graph.in_degree(name)))
        seen.add(name)
    for name in graph.in_edges:
        if name not in seen:
            counts.append((name, graph.in_degree(name)))
    counts.sort(key=_by_second, reverse=True)
    return counts[:n]


def top_by_out_degree(graph, n=10):
    """Packages with the most direct dependencies."""
    counts = []
    for name in graph.all_package_names():
        counts.append((name, graph.out_degree(name)))
    counts.sort(key=_by_second, reverse=True)
    return counts[:n]


def top_by_downloads(graph, n=10):
    """Packages with the highest weekly download counts."""
    rows = []
    for name in graph.nodes:
        package = graph.nodes[name]
        rows.append((name, package.weekly_downloads))
    rows.sort(key=_by_second, reverse=True)
    return rows[:n]


def shortest_dependency_path(graph, from_name, to_name):
    """Shortest dependency chain from from_name to to_name, or None."""
    nx_graph = graph.to_networkx()
    if from_name not in nx_graph or to_name not in nx_graph:
        return None
    try:
        return nx.shortest_path(nx_graph, source=from_name, target=to_name)
    except nx.NetworkXNoPath:
        return None


def filter_by_license(graph, license_substring):
    """Packages whose license name contains the substring (case-insensitive)."""
    needle = license_substring.lower()
    matches = []
    for name in graph.nodes:
        package = graph.nodes[name]
        license_text = (package.license_name or "").lower()
        if needle in license_text:
            matches.append(package)
    return matches


def filter_by_min_downloads(graph, minimum):
    """Packages with at least `minimum` weekly downloads."""
    matches = []
    for name in graph.nodes:
        package = graph.nodes[name]
        if package.weekly_downloads >= minimum:
            matches.append(package)
    return matches


def search_packages(graph, query):
    """Substring search over package names and descriptions (case-insensitive)."""
    needle = query.lower()
    results = []
    for name in graph.nodes:
        package = graph.nodes[name]
        in_name = needle in package.name.lower()
        in_desc = needle in (package.description or "").lower()
        if in_name or in_desc:
            results.append(package)
    return results


def packages_with_vulnerabilities(graph):
    """Packages with at least one known vulnerability."""
    matches = []
    for name in graph.nodes:
        package = graph.nodes[name]
        if len(package.vulnerabilities) > 0:
            matches.append(package)
    return matches


def top_by_vulnerability_count(graph, n=10):
    """Packages ranked by number of known vulnerabilities."""
    counts = []
    for name in graph.nodes:
        package = graph.nodes[name]
        counts.append((name, len(package.vulnerabilities)))
    counts.sort(key=_by_second, reverse=True)
    return counts[:n]
