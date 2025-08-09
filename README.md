# 🔐 CI/CD Pipeline Security Scanner

A simple Python-based tool to scan **GitHub Actions** and **GitLab CI** YAML files for common misconfigurations and security risks.

> ⚠️ Designed for static analysis — this tool checks your pipeline code before execution.

---

## 🚀 Features

- ✅ Detects hardcoded secrets like `AWS_SECRET_ACCESS_KEY`
- ✅ Flags dangerous patterns like `sudo`, `curl | sh`, or unpinned versions (`@latest`)
- ✅ Warns if no `test/lint` step before `build/deploy`
- ✅ Scores your pipeline’s security posture
- ✅ Supports both GitHub Actions & GitLab CI pipelines
- ✅ Beginner-friendly CLI tool (Python-based)

---

## STEPS TO RUN THIS REPO:

```bash
git clone https://github.com/YOUR_USERNAME/cicd-security-scanner.git
cd cicd-security-scanner
pip3 install -r requirements.txt
python3 main.py tests/sample_files/github-actions-example.yml
python3 main.py tests/sample_files/gitlab-ci-example.yml
```

## SAMPLE OUTPUT:
```bash
🔍 Scanning: tests/sample_files/github-actions-example.yml
🛡️  Security Issues Found:
  • build-job: Avoid using 'sudo' in CI environments (least privilege violation) (severity: high)
  • build-job: Avoid using 'curl | sh' pattern, it's dangerous (severity: high)
  • build-job: No testing/linting step detected before build/deploy (severity: medium)
📊 Risk Score: 20



Hii Bro this is Abinesh!, How are you? 
