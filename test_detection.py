from detection.signatures import detect_signatures

result = detect_signatures("UNION SELECT password FROM users")

print("\nDARKTRACE X - SIGNATURE DETECTION TEST")
print(result)