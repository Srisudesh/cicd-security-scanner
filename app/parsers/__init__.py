from .github_actions import scan as scan_github
from .gitlab_ci import scan as scan_gitlab

__all__ = ["scan_github", "scan_gitlab"]
