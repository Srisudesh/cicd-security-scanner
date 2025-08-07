import yaml
from app.parsers import scan_github, scan_gitlab

def scan_cicd_file(file_path: str):
    with open(file_path, 'r') as f:
        data = yaml.safe_load(f)

    if file_path.endswith('.github/workflows/') or "jobs" in data:
        return scan_github(data)
    elif ".gitlab-ci.yml" in file_path or any(isinstance(v, dict) for v in data.values()):
        return scan_gitlab(data)
    else:
        return {
            "risk_score": 0,
            "issues": [{"issue": "Unsupported CI/CD type", "severity": "low"}]
        }
