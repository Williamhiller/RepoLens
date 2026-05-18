"""Zoekt index synchronization helpers."""

from __future__ import annotations

from pathlib import Path
import shutil
import subprocess

from repolens.config import AppConfig, RepoConfig


class ZoektSync:
    """Refresh Zoekt indexes from the current repo working trees."""

    def __init__(self, config: AppConfig) -> None:
        self.config = config

    def enabled(self) -> bool:
        return self.config.search.backend == "zoekt" and self.config.search.zoekt_index_dir is not None

    def available(self) -> bool:
        if not self.enabled():
            return False
        return shutil.which("zoekt-git-index") is not None

    def sync_repo(self, repo: RepoConfig) -> None:
        if not self.enabled():
            return
        if not self.available():
            raise RuntimeError("zoekt-git-index is not installed or not on PATH.")
        index_dir = self.config.search.zoekt_index_dir
        if index_dir is None:
            raise RuntimeError("Zoekt index directory is not configured.")
        index_dir.mkdir(parents=True, exist_ok=True)
        subprocess.run(
            ["zoekt-git-index", "-index", str(index_dir), str(repo.root)],
            check=True,
            capture_output=True,
            text=True,
            timeout=120,
        )

    def sync_all(self) -> None:
        if not self.enabled():
            return
        for repo in self.config.repos.values():
            self.sync_repo(repo)
