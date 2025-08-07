def scan(yaml_data):
    issues = []
    total_risk_score = 0

    risk_weights = {
        "high": 40,
        "medium": 20,
        "low": 10
    }

    jobs = yaml_data.get("jobs", {})

    for job_name, job in jobs.items():
        steps = job.get("steps", [])

        for step in steps:
            if isinstance(step, dict):
                if "run" in step:
                    run_cmd = step["run"]

                    if "sudo" in run_cmd:
                        issues.append({
                            "rule": "No-Sudo",
                            "message": "Avoid using 'sudo' in CI environments (least privilege violation)",
                            "severity": "high",
                            "job": job_name
                        })
                        total_risk_score += risk_weights["high"]

                    if "AWS_SECRET_ACCESS_KEY" in run_cmd:
                        issues.append({
                            "rule": "Hardcoded-AWS-Secrets",
                            "message": "Hardcoded AWS secret found in script",
                            "severity": "high",
                            "job": job_name
                        })
                        total_risk_score += risk_weights["high"]

                    if "curl" in run_cmd and "| sh" in run_cmd:
                        issues.append({
                            "rule": "Curl-Pipe-Sh",
                            "message": "Avoid using curl | sh pattern, it's dangerous",
                            "severity": "high",
                            "job": job_name
                        })
                        total_risk_score += risk_weights["high"]

                    if "test" not in run_cmd.lower() and "lint" not in run_cmd.lower():
                        if "build" in run_cmd.lower() or "deploy" in run_cmd.lower():
                            issues.append({
                                "rule": "No-Test-Before-Build",
                                "message": "No testing/linting step detected before build/deploy",
                                "severity": "medium",
                                "job": job_name
                            })
                            total_risk_score += risk_weights["medium"]

                if "uses" in step:
                    uses_val = step["uses"]
                    if "@latest" in uses_val:
                        issues.append({
                            "rule": "Uses-Latest-Tag",
                            "message": "Avoid using 'latest' tag in actions — use pinned versions",
                            "severity": "medium",
                            "job": job_name
                        })
                        total_risk_score += risk_weights["medium"]

        if "permissions" not in job:
            issues.append({
                "rule": "Missing-Permissions",
                "message": "No 'permissions' block specified — this can overexpose tokens",
                "severity": "medium",
                "job": job_name
            })
            total_risk_score += risk_weights["medium"]

    final_risk_score = max(0, 100 - total_risk_score)

    return {
        "risk_score": final_risk_score,
        "issues": issues
    }
