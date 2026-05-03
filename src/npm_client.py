"""HTTP client for the npm registry and the OSV vulnerability database."""

import json
import os
import time
import requests


class NpmClient:
    def __init__(self, cache_dir="data/cache", request_delay=0.0):
        self.cache_dir = cache_dir
        self.request_delay = request_delay
        if not os.path.exists(self.cache_dir):
            os.makedirs(self.cache_dir)

    def _safe_filename(self, package_name, kind):
        # Scoped names like '@types/node' contain a slash; replace it.
        safe = package_name.replace("/", "__")
        return os.path.join(self.cache_dir, f"{safe}.{kind}.json")

    def _read_cache(self, path):
        if not os.path.exists(path):
            return None
        try:
            with open(path, "r") as f:
                return json.load(f)
        except (json.JSONDecodeError, OSError):
            return None

    def _write_cache(self, path, data):
        with open(path, "w") as f:
            json.dump(data, f)

    def get_metadata(self, package_name):
        """Full registry document for a package, or None if not found."""
        cache_path = self._safe_filename(package_name, "meta")
        cached = self._read_cache(cache_path)
        if cached is not None:
            return cached

        url = f"https://registry.npmjs.org/{package_name}"
        try:
            if self.request_delay > 0:
                time.sleep(self.request_delay)
            response = requests.get(url, timeout=15)
        except requests.RequestException as e:
            print(f"[npm] network error for {package_name}: {e}")
            return None

        if response.status_code == 404:
            return None
        if response.status_code != 200:
            print(f"[npm] unexpected status {response.status_code} for {package_name}")
            return None

        data = response.json()
        self._write_cache(cache_path, data)
        return data

    def get_weekly_downloads(self, package_name):
        """Last-week download count, or 0 if unknown."""
        cache_path = self._safe_filename(package_name, "downloads")
        cached = self._read_cache(cache_path)
        if cached is not None:
            return cached.get("downloads", 0)

        url = f"https://api.npmjs.org/downloads/point/last-week/{package_name}"
        try:
            if self.request_delay > 0:
                time.sleep(self.request_delay)
            response = requests.get(url, timeout=15)
        except requests.RequestException as e:
            print(f"[npm] downloads network error for {package_name}: {e}")
            return 0

        if response.status_code != 200:
            return 0

        data = response.json()
        self._write_cache(cache_path, data)
        return data.get("downloads", 0)

    def get_vulnerabilities(self, package_name):
        """Known vulnerabilities from OSV: list of {"id", "summary"} dicts."""
        cache_path = self._safe_filename(package_name, "osv")
        cached = self._read_cache(cache_path)
        if cached is not None:
            return cached.get("vulns_simple", [])

        url = "https://api.osv.dev/v1/query"
        body = {"package": {"name": package_name, "ecosystem": "npm"}}
        try:
            if self.request_delay > 0:
                time.sleep(self.request_delay)
            response = requests.post(url, json=body, timeout=15)
        except requests.RequestException as e:
            print(f"[osv] network error for {package_name}: {e}")
            return []

        if response.status_code != 200:
            return []

        data = response.json()
        simple = []
        for vuln in data.get("vulns", []):
            simple.append({
                "id": vuln.get("id", ""),
                "summary": vuln.get("summary", ""),
            })
        self._write_cache(cache_path, {"vulns_simple": simple})
        return simple

    def get_latest_version_info(self, package_name):
        """The version dict for the package's latest release, or None."""
        metadata = self.get_metadata(package_name)
        if metadata is None:
            return None
        dist_tags = metadata.get("dist-tags", {})
        latest_version = dist_tags.get("latest")
        if latest_version is None:
            return None
        versions = metadata.get("versions", {})
        return versions.get(latest_version)
