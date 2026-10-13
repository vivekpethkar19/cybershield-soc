from app.phishing.engine import analyze_phishing_url


# ---------------------------------------------------------
# Test 1: Suspicious phishing-style URL
# ---------------------------------------------------------

suspicious_url = (
    "http://secure-login-example.com.verify-user.xyz/login"
)

result = analyze_phishing_url(suspicious_url)

print("\nSuspicious URL Result:")
print(result)

assert result["risk_score"] > 0
assert result["finding_count"] > 0


# ---------------------------------------------------------
# Test 2: HTTPS normal-looking URL
# ---------------------------------------------------------

safe_url = "https://example.com"

safe_result = analyze_phishing_url(safe_url)

print("\nSafe URL Result:")
print(safe_result)

assert safe_result["risk_score"] == 0
assert safe_result["classification"] == "likely_safe"


# ---------------------------------------------------------
# Final result
# ---------------------------------------------------------

print("\nPhishing engine tests passed successfully.")