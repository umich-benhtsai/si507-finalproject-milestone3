"""Tests for the Package class."""

from src.package import Package, make_package_from_registry


def test_package_default_dependencies_is_empty_list_not_shared():
    # Catches the classic mutable-default bug: every Package without
    # an explicit deps list should get its own empty list.
    a = Package("a")
    b = Package("b")
    a.dependencies.append("x")
    assert b.dependencies == []


def test_package_repr_includes_name_and_version():
    p = Package(name="express", version="5.2.1")
    assert "express" in repr(p)
    assert "5.2.1" in repr(p)


def test_make_package_from_registry_with_normal_data():
    version_info = {
        "version": "1.2.3",
        "license": "MIT",
        "description": "a useful library",
        "dependencies": {"left-pad": "^1.0.0", "lodash": "^4.0.0"},
    }
    pkg = make_package_from_registry("foo", version_info, weekly_downloads=999)
    assert pkg.name == "foo"
    assert pkg.version == "1.2.3"
    assert pkg.license_name == "MIT"
    assert pkg.description == "a useful library"
    assert pkg.weekly_downloads == 999
    # Dependencies are stored as a list of names only (no version ranges).
    assert sorted(pkg.dependencies) == ["left-pad", "lodash"]


def test_make_package_from_registry_handles_license_as_dict():
    # Older npm packages encode license as {"type": "...", "url": "..."}.
    # We need to extract the type.
    version_info = {
        "version": "0.1.0",
        "license": {"type": "Apache-2.0", "url": "..."},
        "dependencies": {},
    }
    pkg = make_package_from_registry("foo", version_info)
    assert pkg.license_name == "Apache-2.0"


def test_make_package_from_registry_with_none_returns_placeholder():
    # If npm gave us no version_info (e.g. 404), we still want a Package
    # we can put in the graph -- it will just be a name with empty fields.
    pkg = make_package_from_registry("does-not-exist", None)
    assert pkg.name == "does-not-exist"
    assert pkg.version == ""
    assert pkg.dependencies == []
    assert pkg.weekly_downloads == 0


def test_make_package_from_registry_attaches_vulnerabilities():
    version_info = {"version": "1.0.0", "license": "MIT", "dependencies": {}}
    vulns = [{"id": "GHSA-aaaa", "summary": "ReDoS"}]
    pkg = make_package_from_registry("foo", version_info, vulnerabilities=vulns)
    assert pkg.vulnerabilities == vulns


def test_make_package_from_registry_with_none_keeps_vulnerabilities():
    # Even if the package was not found on npm, OSV may still have data
    # for that name -- we should still attach the vulns to the placeholder.
    vulns = [{"id": "GHSA-bbbb", "summary": "x"}]
    pkg = make_package_from_registry("ghost-pkg", None, vulnerabilities=vulns)
    assert pkg.vulnerabilities == vulns
