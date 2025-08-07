def scan(yaml_data):
    issues = []
    total_risk_score = 0

    risk_weights = {
        "high": 40,
        "medium": 20,
        "low": 10
    }

    reserved_keywords = {
        "stages", "variables", "before_script", "after_script", "image", "services", "default", "include"
    }

    for job_name, job in yaml_data.items():
        if job_name in reserved_keywords or not isinstance(job, dict):
            continue

        scripts = job.get("script", [])
        if isinstance(scripts, str):
            scripts = [scripts]

        for script in scripts:
            if "sudo" in script:
                issues.append({
                    "rule": "No-Sudo",
                    "message": "Avoid using 'sudo' in CI environments (least privilege violation)",
                    "severity": "high",
                    "job": job_name
                })
                total_risk_score += risk_weights["high"]

            if "AWS_SECRET_ACCESS_KEY" in script:
                issues.append({
                    "rule": "Hardcoded-AWS-Secrets",
                    "message": "Hardcoded AWS secret found in script",
                    "severity": "high",
                    "job": job_name
                })
                total_risk_score += risk_weights["high"]

            if "curl" in script and "| sh" in script:
                issues.append({
                    "rule": "Curl-Pipe-Sh",
                    "message": "Avoid using curl | sh pattern, it's dangerous",
                    "severity": "high",
                    "job": job_name
                })
                total_risk_score += risk_weights["high"]

            if "test" not in script.lower() and "lint" not in script.lower():
                if "build" in script.lower() or "deploy" in script.lower():
                    issues.append({
                        "rule": "No-Test-Before-Build",
                        "message": "No testing/linting step detected before build/deploy",
                        "severity": "medium",
                        "job": job_name
                    })
                    total_risk_score += risk_weights["medium"]

        image = job.get("image", "")
        if isinstance(image, str) and ":latest" in image:
            issues.append({
                "rule": "Uses-Latest-Image",
                "message": "Avoid using 'latest' Docker tag — use pinned versions",
                "severity": "medium",
                "job": job_name
            })
            total_risk_score += risk_weights["medium"]

        if "only" not in job and "rules" not in job:
            issues.append({
                "rule": "Missing-Only-Or-Rules",
                "message": "Job does not specify 'only' or 'rules' — could run in unintended contexts",
                "severity": "medium",
                "job": job_name
            })
            total_risk_score += risk_weights["medium"]

    final_risk_score = max(0, 100 - total_risk_score)

    return {
        "risk_score": final_risk_score,
        "issues": issues
    }
