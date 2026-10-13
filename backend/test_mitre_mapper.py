from app.mitre.mapper import (
    map_detection_to_mitre
)


# =========================================================
# TEST AUTH-001
# =========================================================

auth_detection = {
    "rule_id": "AUTH-001",
    "rule_name": "Multiple Failed Login Attempts"
}

auth_result = map_detection_to_mitre(
    auth_detection
)

assert auth_result is not None
assert auth_result["technique_id"] == "T1110"
assert auth_result["found"] is True
assert auth_result["name"] == "Brute Force"

print(
    "AUTH-001 mapping:"
)
print(
    auth_result
)


# =========================================================
# TEST EXEC-001
# =========================================================

exec_detection = {
    "rule_id": "EXEC-001",
    "rule_name": "Suspicious Command Execution"
}

exec_result = map_detection_to_mitre(
    exec_detection
)

assert exec_result is not None
assert exec_result["technique_id"] == "T1059"
assert exec_result["found"] is True
assert (
    exec_result["name"]
    == "Command and Scripting Interpreter"
)

print(
    "\nEXEC-001 mapping:"
)
print(
    exec_result
)


# =========================================================
# TEST GENERIC RULE
# =========================================================

generic_detection = {
    "rule_id": "GEN-001",
    "rule_name": "High Severity Security Event"
}

generic_result = map_detection_to_mitre(
    generic_detection
)

assert generic_result is None

print(
    "\nGEN-001 mapping: None (expected)"
)


print(
    "\nMITRE database mapping tests passed successfully."
)