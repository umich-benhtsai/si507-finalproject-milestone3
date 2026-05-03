"""Package: one node in the npm dependency graph."""


class Package:
    def __init__(self, name, version="", license_name="", description="",
                 weekly_downloads=0, dependencies=None, vulnerabilities=None):
        self.name = name
        self.version = version
        self.license_name = license_name
        self.description = description
        self.weekly_downloads = weekly_downloads
        if dependencies is None:
            dependencies = []
        self.dependencies = dependencies
        if vulnerabilities is None:
            vulnerabilities = []
        self.vulnerabilities = vulnerabilities

    def __repr__(self):
        return f"Package({self.name}@{self.version})"


def make_package_from_registry(name, version_info, weekly_downloads=0,
                               vulnerabilities=None):
    """Build a Package from the dict returned by the npm registry."""
    if vulnerabilities is None:
        vulnerabilities = []
    if version_info is None:
        return Package(name=name, vulnerabilities=vulnerabilities)

    # 'license' can be a string or {"type": "MIT", "url": "..."}.
    raw_license = version_info.get("license", "")
    if isinstance(raw_license, dict):
        license_name = raw_license.get("type", "")
    else:
        license_name = raw_license or ""

    deps_dict = version_info.get("dependencies", {})
    dep_names = list(deps_dict.keys())

    return Package(
        name=name,
        version=version_info.get("version", ""),
        license_name=license_name,
        description=version_info.get("description", ""),
        weekly_downloads=weekly_downloads,
        dependencies=dep_names,
        vulnerabilities=vulnerabilities,
    )
