# npm Package Dependency Graph Explorer

SI 507 Final Project.

**Live app:** <https://si507-finalproject-milestone3-pngvnz3fgdjliaksypotzq.streamlit.app/>

A Streamlit app for exploring the dependency graph of the npm package
ecosystem. Pick a starting package, crawl its dependencies, and look
at the resulting network: which packages are most depended on, what
the dependency chain between any two packages looks like, and which
packages have known security vulnerabilities.

## What it does

- **Crawls the npm registry** starting from a seed package you choose,
  walking outward through its dependencies up to a depth you pick.
- **Builds a directed graph** where each node is a package and each
  edge points from a package to one of its dependencies.
- **Lets you explore** the graph through four different views (see
  below).

Nodes carry the package's name, version, license, weekly download
count, description, and any known vulnerabilities.

## Data sources

| Endpoint | Used for |
| --- | --- |
| `https://registry.npmjs.org/<package>` | package metadata + dependencies |
| `https://api.npmjs.org/downloads/point/last-week/<package>` | weekly downloads |
| `https://api.osv.dev/v1/query` | known vulnerabilities |

All three are public and require no authentication. API responses are
saved to `data/cache/` so re-running a crawl uses the cache instead of
re-hitting the network.

## Setup

```bash
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

## Run the app

```bash
streamlit run app.py
```

The app will open in your browser at `http://localhost:8501`.

In the sidebar:
1. Type a seed package name (`express`, `react`, `lodash`, etc.).
2. Pick a max depth and a strategy (BFS or DFS).
3. Click **Crawl**.
4. Pick one of the four interaction modes.

## Interaction modes

1. **Crawl & Visualize** — interactive force-directed graph of the
   crawled packages. Larger circles = more packages depend on them.
2. **Package Detail** — search for a package and see its version,
   license, downloads, description, direct dependencies, and known
   vulnerabilities.
3. **Path Finding** — pick two packages and find the shortest chain
   of dependencies between them. The path is highlighted on the graph.
4. **Rankings & Filters** — top packages by in-degree, out-degree,
   and weekly downloads; filter by license or minimum download count;
   list packages with known security vulnerabilities.

## Project layout

```
app.py              # Streamlit interface
requirements.txt
src/
  npm_client.py     # NpmClient: talks to npm + OSV, caches responses
  package.py        # Package class (one node)
  graph.py          # DependencyGraph class
  crawler.py        # Crawler: BFS / DFS walk of the registry
  analysis.py       # rankings, path finding, filters, search
tests/              # pytest suite
data/cache/         # cached API responses (auto-created)
```

## Tests

```bash
pytest tests/
```
