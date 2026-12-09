from detection.ml_detector import MLThreatDetector
from detection.detector import analyze_activity

# Create ML detector
ml = MLThreatDetector()

# Sample training data
training_data = [
    [100, 5000, 10, 0],
    [120, 6000, 12, 1],
    [90, 4500, 8, 0],
    [110, 5500, 11, 0],
    [130, 6500, 13, 1],
    [95, 4800, 9, 0],
    [105, 5200, 10, 0],
    [115, 5800, 11, 1],
    [85, 4000, 7, 0],
    [125, 6200, 12, 1],
    [100, 5100, 10, 0],
    [108, 5300, 10, 0]
]

# Train ML model
print("\nTRAINING ML MODEL")
print(ml.train(training_data))

# Run hybrid detection
print("\nRUNNING HYBRID DETECTION")

result = analyze_activity(
    input_data="UNION SELECT password FROM users",
    network_features=[10000, 900000, 1, 500],
    ml_detector=ml,
    source_ip="192.168.1.88"
)

print("\nDARKTRACE X RESULTS")
print(result)