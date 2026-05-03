"""Directed graph of npm packages."""

import networkx as nx


class DependencyGraph:
    def __init__(self):
        self.nodes = {}      # name -> Package
        self.out_edges = {}  # name -> set of dependency names
        self.in_edges = {}   # name -> set of dependent names

    def add_package(self, package):
        self.nodes[package.name] = package
        if package.name not in self.out_edges:
            self.out_edges[package.name] = set()
        if package.name not in self.in_edges:
            self.in_edges[package.name] = set()

    def add_edge(self, from_name, to_name):
        for name in (from_name, to_name):
            if name not in self.out_edges:
                self.out_edges[name] = set()
            if name not in self.in_edges:
                self.in_edges[name] = set()
        self.out_edges[from_name].add(to_name)
        self.in_edges[to_name].add(from_name)

    def has_package(self, name):
        return name in self.nodes

    def get_package(self, name):
        return self.nodes.get(name)

    def all_package_names(self):
        return list(self.nodes.keys())

    def dependencies_of(self, name):
        return sorted(self.out_edges.get(name, set()))

    def dependents_of(self, name):
        return sorted(self.in_edges.get(name, set()))

    def in_degree(self, name):
        return len(self.in_edges.get(name, set()))

    def out_degree(self, name):
        return len(self.out_edges.get(name, set()))

    def size(self):
        edge_count = 0
        for deps in self.out_edges.values():
            edge_count += len(deps)
        return (len(self.nodes), edge_count)

    def to_networkx(self):
        g = nx.DiGraph()
        for name in self.nodes:
            package = self.nodes[name]
            g.add_node(
                name,
                version=package.version,
                license=package.license_name,
                downloads=package.weekly_downloads,
                description=package.description,
            )
        for name in self.out_edges:
            if name not in g:
                g.add_node(name)
        for from_name in self.out_edges:
            for to_name in self.out_edges[from_name]:
                g.add_edge(from_name, to_name)
        return g
