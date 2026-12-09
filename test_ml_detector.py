from detection.ml_detector import MLThreatDetector

detector = MLThreatDetector()

# Sample normal network traffic for demonstration
training_data = [
    [100, 5000, 10, 0],
    [120, 6000, 12, 1],
    [90, 4500, 9, 0],
    [110, 5500, 11, 0],
    [130, 6500, 13, 1],
    [105, 5200, 10, 0],
    [95, 4800, 9, 0],
    [115, 5800, 12, 1],
    [125, 6200, 13, 0],
    [100, 5100, 10, 0],
    [108, 5300, 11, 0],
    [98, 4900, 9, 0]
]

print("TRAINING DARKTRACE X ML DETECTOR")

print(detector.train(training_data))

print("\nTESTING NORMAL TRAFFIC")

print(detector.predict([105, 5200, 10, 0]))

print("\nTESTING UNUSUAL TRAFFIC")

print(detector.predict([10000, 900000, 1, 500]))