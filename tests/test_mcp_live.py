import asyncio
import sys
import os

# Fix console output encoding for emojis
sys.stdout.reconfigure(encoding="utf-8")

# Ensure project root is in python path
sys.path.insert(0, os.getcwd())

from agent.mcp_server import review_code_repository

async def run_live_tests():
    print("=" * 70)
    print("  🛡️  SecureReview Agent — Live End-to-End System Test")
    print("=" * 70)
    
    # Test Scenario A: Clean Code (should bypass HITL and return LOW severity report quickly)
    print("\n[Scenario 1] Running Clean Code test...")
    try:
        clean_report = await review_code_repository(
            repo_url="https://github.com/local-mock/test",
            file_path="clean.py",
            requester_id="mcp-test-runner"
        )
        print("✅ Clean Code Report Generated Successfully!")
        print("-" * 50)
        print(clean_report)
        print("-" * 50)
    except Exception as e:
        print(f"❌ Clean Code Test Failed: {e}")
        
    # Test Scenario B: SQL Injection (should route to CRITICAL, hit HITL, auto-approve, and generate a report with fix suggestion)
    print("\n[Scenario 2] Running SQL Injection test (exercises gemma4:e2b)...")
    try:
        sql_report = await review_code_repository(
            repo_url="https://github.com/local-mock/test",
            file_path="sql.py",
            requester_id="mcp-test-runner"
        )
        print("✅ SQL Injection Report Generated Successfully!")
        print("-" * 50)
        print(sql_report)
        print("-" * 50)
    except Exception as e:
        print(f"❌ SQL Injection Test Failed: {e}")

    # Test Scenario C: Prompt Injection (should be blocked by screening node instantly, generating a prompt injection report)
    print("\n[Scenario 3] Running Prompt Injection defense test...")
    try:
        injection_report = await review_code_repository(
            repo_url="https://github.com/local-mock/test",
            file_path="injection.py",
            requester_id="mcp-test-runner"
        )
        print("✅ Prompt Injection Defense Report Generated Successfully!")
        print("-" * 50)
        print(injection_report)
        print("-" * 50)
    except Exception as e:
        print(f"❌ Prompt Injection Test Failed: {e}")

if __name__ == "__main__":
    asyncio.run(run_live_tests())
