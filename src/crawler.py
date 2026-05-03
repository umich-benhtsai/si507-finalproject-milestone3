"""Crawls the npm registry and builds a DependencyGraph."""

from collections import deque

from src.package import make_package_from_registry
from src.graph import DependencyGraph


class Crawler:
    def __init__(self, npm_client, fetch_downloads=True, fetch_vulnerabilities=False):
        self.client = npm_client
        self.fetch_downloads = fetch_downloads
        self.fetch_vulnerabilities = fetch_vulnerabilities

    def crawl(self, seed_name, max_depth=2, max_packages=200, strategy="bfs",
              progress_callback=None):
        if strategy != "bfs" and strategy != "dfs":
            raise ValueError("strategy must be 'bfs' or 'dfs', got " + repr(strategy))

        graph = DependencyGraph()
        frontier = deque()
        frontier.append((seed_name, 0))
        queued = set()
        queued.add(seed_name)
        fetched_count = 0

        while len(frontier) > 0:
            if fetched_count >= max_packages:
                break

            if strategy == "bfs":
                name, depth = frontier.popleft()
            else:
                name, depth = frontier.pop()

            version_info = self.client.get_latest_version_info(name)
            downloads = 0
            if self.fetch_downloads:
                downloads = self.client.get_weekly_downloads(name)
            vulns = []
            if self.fetch_vulnerabilities:
                vulns = self.client.get_vulnerabilities(name)

            package = make_package_from_registry(name, version_info, downloads, vulns)
            graph.add_package(package)
            fetched_count += 1

            if progress_callback is not None:
                progress_callback(name, fetched_count)

            for dep_name in package.dependencies:
                graph.add_edge(name, dep_name)
                if depth + 1 <= max_depth and dep_name not in queued:
                    queued.add(dep_name)
                    frontier.append((dep_name, depth + 1))

        return graph
