"""CITATION.cff: how to cite AIRLOCK, kept in step with the repository and the version."""

from __future__ import annotations

from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[2]


def test_citation_file_matches_the_repository() -> None:
    cff = yaml.safe_load((REPO / "CITATION.cff").read_text(encoding="utf-8"))
    main = yaml.safe_load((REPO / "ansible/group_vars/all/main.yml").read_text(encoding="utf-8"))
    assert cff["cff-version"] == "1.2.0"
    assert cff["repository-code"] == "https://github.com/VonTerraProject501c3/airlock_forensics"
    assert cff["license"] == "Apache-2.0"
    assert cff["version"] == main["airlock_version"]
    # Repository text names no person (AGENTS.md): the authors are the contributors.
    assert cff["authors"] == [{"name": "The AIRLOCK contributors"}]
