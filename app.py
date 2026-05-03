"""Streamlit interface for the npm Dependency Graph Explorer."""

import os
import tempfile

import streamlit as st
from pyvis.network import Network

from src.npm_client import NpmClient
from src.crawler import Crawler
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


def package_downloads(p):
    return p.weekly_downloads


# ---------- page setup ----------

st.set_page_config(page_title="npm Dependency Graph Explorer", layout="wide")
st.title("npm Dependency Graph Explorer")
st.caption(
    "SI 507 Final Project. Crawl the npm registry from a seed package and "
    "explore the resulting dependency graph."
)


# ---------- helpers ----------

def render_pyvis(graph, highlight_path=None):
    """Render the graph as an interactive pyvis network embedded in Streamlit."""
    net = Network(
        height="600px",
        width="100%",
        directed=True,
        bgcolor="#ffffff",
        cdn_resources="remote",
    )
    net.barnes_hut()

    if highlight_path:
        path_set = set(highlight_path)
    else:
        path_set = set()
    path_edges = set()
    if highlight_path and len(highlight_path) > 1:
        for i in range(len(highlight_path) - 1):
            path_edges.add((highlight_path[i], highlight_path[i + 1]))

    all_names = set(graph.nodes.keys()) | set(graph.out_edges.keys())
    for name in all_names:
        package = graph.get_package(name)
        in_deg = graph.in_degree(name)
        size = 12 + min(in_deg * 4, 40)
        if package is not None:
            tooltip = (
                f"{package.name}@{package.version}\n"
                f"license: {package.license_name or '-'}\n"
                f"weekly downloads: {package.weekly_downloads:,}\n"
                f"in-degree: {in_deg}"
            )
        else:
            tooltip = f"{name}\n(not crawled)"
        color = "#ff4d4d" if name in path_set else "#5b9bd5"
        net.add_node(name, label=name, title=tooltip, size=size, color=color)

    for from_name in graph.out_edges:
        for to_name in graph.out_edges[from_name]:
            edge_color = "#ff4d4d" if (from_name, to_name) in path_edges else "#999999"
            net.add_edge(from_name, to_name, color=edge_color)

    html_path = os.path.join(tempfile.gettempdir(), "npm_graph.html")
    net.write_html(html_path, notebook=False)
    with open(html_path, "r") as f:
        html_str = f.read()
    st.components.v1.html(html_str, height=620, scrolling=True)


# ---------- crawl runner ----------

if "graph" not in st.session_state:
    st.session_state.graph = None
    st.session_state.seed = None


def run_crawl(seed, max_depth, max_packages, strategy, fetch_downloads, fetch_vulns):
    client = NpmClient(cache_dir="data/cache")
    crawler = Crawler(
        client,
        fetch_downloads=fetch_downloads,
        fetch_vulnerabilities=fetch_vulns,
    )

    progress_bar = st.progress(0.0, text="Crawling...")

    def on_progress(name, count):
        ratio = min(count / max_packages, 1.0)
        progress_bar.progress(ratio, text=f"Fetched {count}/{max_packages}: {name}")

    graph = crawler.crawl(
        seed_name=seed,
        max_depth=max_depth,
        max_packages=max_packages,
        strategy=strategy,
        progress_callback=on_progress,
    )
    progress_bar.empty()
    return graph


# ---------- sidebar ----------

st.sidebar.header("Crawl settings")
seed_input = st.sidebar.text_input("Seed package", value="express")
max_depth = st.sidebar.slider("Max depth", min_value=1, max_value=5, value=2)
max_packages = st.sidebar.slider("Max packages", min_value=10, max_value=500, value=80, step=10)
strategy = st.sidebar.radio("Strategy", options=["bfs", "dfs"], index=0)
fetch_downloads = st.sidebar.checkbox("Fetch weekly downloads (slower)", value=True)
fetch_vulns = st.sidebar.checkbox("Fetch known vulnerabilities from OSV (slower)", value=True)

if st.sidebar.button("Crawl"):
    if seed_input.strip() == "":
        st.sidebar.error("Please enter a seed package name.")
    else:
        with st.spinner(f"Crawling {seed_input} ..."):
            st.session_state.graph = run_crawl(
                seed=seed_input.strip(),
                max_depth=max_depth,
                max_packages=max_packages,
                strategy=strategy,
                fetch_downloads=fetch_downloads,
                fetch_vulns=fetch_vulns,
            )
            st.session_state.seed = seed_input.strip()

st.sidebar.divider()
mode = st.sidebar.radio(
    "Interaction mode",
    options=[
        "1. Crawl & Visualize",
        "2. Package Detail",
        "3. Path Finding",
        "4. Rankings & Filters",
    ],
    index=0,
)


# ---------- main ----------

graph = st.session_state.graph
if graph is None:
    st.info("Use the sidebar to crawl a seed package, then pick an interaction mode.")
    st.stop()

nodes_count, edges_count = graph.size()
st.success(
    f"Loaded graph rooted at **{st.session_state.seed}**: "
    f"{nodes_count} packages, {edges_count} dependency edges."
)


# ---------- mode 1: crawl & visualize ----------

if mode.startswith("1"):
    st.subheader("Crawl & Visualize")
    st.write(
        "Each circle is an npm package. An arrow from A to B means "
        "A depends on B. Bigger circles = more packages depend on them."
    )
    render_pyvis(graph)


# ---------- mode 2: package detail ----------

elif mode.startswith("2"):
    st.subheader("Package Detail")

    query = st.text_input("Search for a package (name or description substring)")
    if query:
        results = search_packages(graph, query)
        st.write(f"{len(results)} match(es).")
        names = [p.name for p in results]
    else:
        names = sorted(graph.all_package_names())

    if not names:
        st.warning("No matches.")
    else:
        selected = st.selectbox("Pick a package", options=names)
        package = graph.get_package(selected)
        if package is None:
            st.warning("That package was discovered as a dependency target but not crawled.")
        else:
            col1, col2 = st.columns(2)
            with col1:
                st.metric("Version", package.version or "-")
                st.metric("License", package.license_name or "-")
            with col2:
                st.metric("Weekly downloads", f"{package.weekly_downloads:,}")
                st.metric("In-degree (dependents)", graph.in_degree(selected))
            st.write("**Description:**", package.description or "(no description)")
            st.markdown(
                f"[Open on npmjs.com](https://www.npmjs.com/package/{selected})"
            )

            vulns = package.vulnerabilities
            if vulns:
                st.error(f"{len(vulns)} known vulnerabilit"
                         f"{'y' if len(vulns) == 1 else 'ies'} from OSV")
                for v in vulns[:5]:
                    st.write(f"- **{v.get('id', '')}** — {v.get('summary', '')}")
                if len(vulns) > 5:
                    st.caption(f"... and {len(vulns) - 5} more")
            else:
                st.success("No known vulnerabilities (per OSV).")

            st.write("---")
            st.write("**Direct dependencies (this package depends on):**")
            deps = graph.dependencies_of(selected)
            if deps:
                st.write(", ".join(deps))
            else:
                st.write("(none)")

            st.write("**Dependents (these packages depend on this one):**")
            dependents = graph.dependents_of(selected)
            if dependents:
                st.write(", ".join(dependents))
            else:
                st.write("(none in this crawl)")


# ---------- mode 3: path finding ----------

elif mode.startswith("3"):
    st.subheader("Path Finding")
    st.write(
        "Find the shortest chain of dependencies from one package to another. "
        "Both packages must already be in the crawled graph."
    )

    all_names = sorted(set(list(graph.nodes.keys()) + list(graph.in_edges.keys())))
    col1, col2 = st.columns(2)
    with col1:
        from_name = st.selectbox("From", options=all_names, index=0)
    with col2:
        default_idx = 1 if len(all_names) > 1 else 0
        to_name = st.selectbox("To", options=all_names, index=default_idx)

    if st.button("Find path"):
        path = shortest_dependency_path(graph, from_name, to_name)
        if path is None:
            st.error(f"No dependency path from {from_name} to {to_name}.")
        else:
            st.success(f"Path length: {len(path) - 1} hops")
            st.write(" → ".join(path))
            st.write("---")
            st.write("Path highlighted in red below:")
            render_pyvis(graph, highlight_path=path)


# ---------- mode 4: rankings & filters ----------

elif mode.startswith("4"):
    st.subheader("Rankings & Filters")

    tab1, tab2, tab3, tab4, tab5 = st.tabs([
        "Most depended on",
        "Most dependencies",
        "Most downloaded",
        "Filters",
        "Security risk (OSV)",
    ])

    with tab1:
        st.write("Packages ranked by how many other packages depend on them.")
        rows = top_by_in_degree(graph, n=15)
        st.table({"package": [r[0] for r in rows], "dependents": [r[1] for r in rows]})

    with tab2:
        st.write("Packages ranked by how many direct dependencies they declare.")
        rows = top_by_out_degree(graph, n=15)
        st.table({"package": [r[0] for r in rows], "dependencies": [r[1] for r in rows]})

    with tab3:
        st.write("Packages ranked by weekly download count.")
        rows = top_by_downloads(graph, n=15)
        st.table({"package": [r[0] for r in rows], "weekly_downloads": [r[1] for r in rows]})

    with tab4:
        st.write("**Filter by license**")
        license_query = st.text_input("License substring (e.g. 'MIT', 'Apache')", value="MIT")
        if license_query:
            matches = filter_by_license(graph, license_query)
            st.write(f"{len(matches)} package(s) match.")
            if matches:
                st.table({
                    "package": [p.name for p in matches],
                    "license": [p.license_name for p in matches],
                    "weekly_downloads": [p.weekly_downloads for p in matches],
                })

        st.write("---")
        st.write("**Filter by minimum weekly downloads**")
        min_dl = st.number_input("Minimum weekly downloads", min_value=0, value=1_000_000, step=100_000)
        matches = filter_by_min_downloads(graph, min_dl)
        st.write(f"{len(matches)} package(s) above threshold.")
        if matches:
            matches_sorted = sorted(matches, key=package_downloads, reverse=True)
            st.table({
                "package": [p.name for p in matches_sorted],
                "weekly_downloads": [p.weekly_downloads for p in matches_sorted],
            })

    with tab5:
        st.write("Packages in this crawl with known vulnerabilities from OSV.")
        vulnerable = packages_with_vulnerabilities(graph)
        if not vulnerable:
            st.info(
                "No vulnerabilities found. (Make sure you crawled with "
                "'Fetch known vulnerabilities from OSV' checked.)"
            )
        else:
            top_vuln = top_by_vulnerability_count(graph, n=20)
            top_vuln = [row for row in top_vuln if row[1] > 0]
            st.table({
                "package": [row[0] for row in top_vuln],
                "known_vulns": [row[1] for row in top_vuln],
            })
            st.caption(
                f"{len(vulnerable)} of {nodes_count} packages in this crawl "
                f"have at least one known vulnerability."
            )
