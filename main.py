import argparse
import yaml
from app.scanner import scan_cicd_file

def main():
    parser = argparse.ArgumentParser(description="CI/CD Security Validator")
    parser.add_argument("filepath", help="Path to CI/CD YAML file (GitHub Actions or GitLab CI)")
    args = parser.parse_args()
    file_path = args.filepath

    # Optional YAML validation
    try:
        with open(file_path, "r") as f:
            yaml.safe_load(f)
    except yaml.YAMLError:
        print("❌ Invalid YAML file.")
        return

    # Run scan
    result = scan_cicd_file(file_path)

    print(f"\n🔍 Scanning: {file_path}")
    print("🛡️  Security Issues Found:")
    issues = result.get("issues", [])
    
    if not issues:
        print("  ✅ No issues found.")
    else:
        for issue in issues:
            rule = issue.get("rule", "No-Rule-ID")
            message = issue.get("message", "No message provided")
            severity = issue.get("severity", "unknown")
            print(f"  • {rule}: {message} (severity: {severity})")

    print(f"\n📊 Risk Score: {result.get('risk_score', 0)}")

if __name__ == "__main__":
    main()
