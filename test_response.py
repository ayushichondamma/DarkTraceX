from response.responder import respond_to_threat

print("\nDARKTRACE X - AUTOMATED RESPONSE TEST")

threat = {
    "threat_type": "SQL INJECTION",
    "source_ip": "192.168.1.88",
    "severity": "CRITICAL"
}

result = respond_to_threat(threat)

print("\nRESPONSE RESULT:")
print(result)