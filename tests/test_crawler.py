"""Tests for Crawler. Uses a FakeNpmClient so no network calls happen."""

import pytest

from src.crawler import Crawler


class FakeNpmClient:
    """Stand-in for NpmClient that returns canned data without network I/O."""

    def __init__(self, database, downloads=None, vulns=None):
        self.database = database
        self.downloads = downloads or {}
        self.vulns = vulns or {}
        self.metadata_calls = []
        self.downloads_calls = []
        self.vuln_calls = []

    def get_latest_version_info(self, name):
        self.metadata_calls.append(name)
        return self.database.get(name)

    def get_weekly_downloads(self, name):
        self.downloads_calls.append(name)
        return self.downloads.get(name, 0)

    def get_vulnerabilities(self, name):
        self.vuln_calls.append(name)
        return self.vulns.get(name, [])


# A small fake ecosystem:
#   root depends on a and b
#   a depends on c
#   b depends on c
#   c has no dependencies
SMALL_ECOSYSTEM = {
    "root": {"version": "1.0.0", "license": "MIT", "description": "",
             "dependencies": {"a": "*", "b": "*"}},
    "a":    {"version": "1.0.0", "license": "MIT", "description": "",
             "dependencies": {"c": "*"}},
    "b":    {"version": "1.0.0", "license": "MIT", "description": "",
             "dependencies": {"c": "*"}},
    "c":    {"version": "1.0.0", "license": "MIT", "description": "",
             "dependencies": {}},
}


def test_bfs_crawl_reaches_everything_within_depth():
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    graph = crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    assert set(graph.all_package_names()) == {"root", "a", "b", "c"}


def test_crawl_records_correct_edges():
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    graph = crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    assert graph.dependencies_of("root") == ["a", "b"]
    assert graph.dependencies_of("a") == ["c"]
    assert graph.dependencies_of("b") == ["c"]
    # c is a leaf in our fake data.
    assert graph.dependencies_of("c") == []


def test_crawl_does_not_fetch_same_package_twice():
    # Both a and b depend on c. We should still only fetch c once.
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    assert client.metadata_calls.count("c") == 1


def test_max_depth_stops_expansion():
    # depth 1 should fetch root + a + b but NOT c.
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    graph = crawler.crawl("root", max_depth=1, max_packages=100, strategy="bfs")
    assert set(graph.all_package_names()) == {"root", "a", "b"}
    # The edge from a -> c (and b -> c) should still be recorded even
    # though c was not crawled, because the crawler sees a's deps list.
    assert "c" in graph.dependencies_of("a")
    assert graph.get_package("c") is None  # c itself was not fetched


def test_max_packages_caps_crawl():
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    graph = crawler.crawl("root", max_depth=5, max_packages=2, strategy="bfs")
    nodes, _edges = graph.size()
    assert nodes == 2


def test_invalid_strategy_raises_value_error():
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    with pytest.raises(ValueError):
        crawler.crawl("root", strategy="random")


def test_dfs_visits_in_depth_first_order():
    # In our small ecosystem, BFS from root visits [root, a, b, c]
    # but DFS will go down one branch first: [root, b, c, a] or
    # [root, a, c, b] depending on which child gets pushed last.
    # The key invariant we test: c is visited before the other top-level
    # child finishes (i.e. a leaf is reached before all root's children
    # are explored).
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    crawler.crawl("root", max_depth=5, max_packages=100, strategy="dfs")
    order = client.metadata_calls
    # First fetch is always the seed.
    assert order[0] == "root"
    # In DFS, c is fetched before all of root's direct children -- because
    # DFS dives down one branch before backing up to the other. So the
    # fetch of c comes before at least one of {a, b}.
    c_pos = order.index("c")
    a_pos = order.index("a")
    b_pos = order.index("b")
    assert c_pos < max(a_pos, b_pos)


def test_progress_callback_is_called_once_per_fetch():
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    seen = []

    def cb(name, count):
        seen.append((name, count))

    crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs",
                  progress_callback=cb)
    # 4 packages = 4 callback fires; counts must be 1, 2, 3, 4 in order.
    assert [count for _name, count in seen] == [1, 2, 3, 4]


def test_unknown_seed_creates_placeholder_node():
    # If the seed is not in the registry, the crawler should still
    # create a graph with a placeholder Package for it (and no edges).
    client = FakeNpmClient(SMALL_ECOSYSTEM)
    crawler = Crawler(client, fetch_downloads=False)
    graph = crawler.crawl("does-not-exist", max_depth=2, max_packages=10,
                          strategy="bfs")
    assert graph.has_package("does-not-exist")
    assert graph.get_package("does-not-exist").dependencies == []


def test_fetch_downloads_flag_skips_downloads_api():
    # When fetch_downloads is False, the downloads API should never be called.
    client = FakeNpmClient(SMALL_ECOSYSTEM, downloads={"root": 100})
    crawler = Crawler(client, fetch_downloads=False)
    crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    assert client.downloads_calls == []


def test_fetch_vulnerabilities_off_by_default():
    # OSV is an extra HTTP call per package, so it should be opt-in.
    client = FakeNpmClient(SMALL_ECOSYSTEM, vulns={"root": [{"id": "X"}]})
    crawler = Crawler(client, fetch_downloads=False)
    crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    assert client.vuln_calls == []


def test_fetch_vulnerabilities_attaches_them_to_packages():
    client = FakeNpmClient(
        SMALL_ECOSYSTEM,
        vulns={
            "a": [{"id": "GHSA-aaaa", "summary": "bad thing"}],
            "c": [{"id": "GHSA-cccc", "summary": "another"}],
        },
    )
    crawler = Crawler(client, fetch_downloads=False, fetch_vulnerabilities=True)
    graph = crawler.crawl("root", max_depth=2, max_packages=100, strategy="bfs")
    # OSV called once per fetched package.
    assert sorted(client.vuln_calls) == sorted(client.metadata_calls)
    # Vuln data attached to the right packages.
    assert graph.get_package("a").vulnerabilities[0]["id"] == "GHSA-aaaa"
    assert graph.get_package("c").vulnerabilities[0]["id"] == "GHSA-cccc"
    assert graph.get_package("root").vulnerabilities == []
