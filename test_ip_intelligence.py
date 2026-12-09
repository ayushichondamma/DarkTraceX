from intelligence.ip_intelligence import analyze_ip

print("\nDARKTRACE X - IP INTELLIGENCE TEST")

print("\nTEST 1: PRIVATE IP")

print(
    analyze_ip(
        "192.168.1.88",
        "HIGH",
        "PORT SCANNING"
    )
)

print("\nTEST 2: PUBLIC IP")

print(
    analyze_ip(
        "8.8.8.8",
        "CRITICAL",
        "SUSPICIOUS NETWORK ACTIVITY"
    )
)