import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

# ============================================================
# DARKTRACE X - MACHINE LEARNING DETECTOR
# ============================================================

class MLThreatDetector:

    def __init__(self):

        self.scaler = StandardScaler()

        self.model = IsolationForest(
            n_estimators=100,
            contamination=0.10,
            random_state=42
        )

        self.is_trained = False

    # --------------------------------------------------------
    # TRAIN MODEL
    # --------------------------------------------------------

    def train(self, training_data):

        data = np.array(training_data, dtype=float)

        if data.ndim != 2 or data.shape[1] != 4:
            raise ValueError(
                "Training data must contain exactly 4 features."
            )

        if len(data) < 10:
            raise ValueError(
                "At least 10 training samples are required."
            )

        scaled_data = self.scaler.fit_transform(data)

        self.model.fit(scaled_data)

        self.is_trained = True

        return {
            "success": True,
            "message": "ML anomaly detection model trained.",
            "training_samples": len(data)
        }

    # --------------------------------------------------------
    # PREDICT NETWORK ACTIVITY
    # --------------------------------------------------------

    def predict(self, network_features):

        if not self.is_trained:
            return {
                "success": False,
                "message": "Model has not been trained."
            }

        if len(network_features) != 4:
            return {
                "success": False,
                "message": "Exactly 4 network features are required."
            }

        try:

            features = np.array(
                network_features,
                dtype=float
            ).reshape(1, -1)

            if not np.isfinite(features).all():
                raise ValueError("Features must contain finite numbers.")

            scaled_features = self.scaler.transform(features)

            prediction = self.model.predict(scaled_features)

            anomaly_score = self.model.decision_function(
                scaled_features
            )[0]

            is_anomaly = prediction[0] == -1

            return {
                "success": True,
                "anomaly_detected": bool(is_anomaly),
                "anomaly_score": round(float(anomaly_score), 4),
                "detection_method": "ISOLATION FOREST"
            }

        except (ValueError, TypeError) as error:

            return {
                "success": False,
                "message": str(error)
            }


# ============================================================
# FOUR NETWORK FEATURES
# ============================================================
# 1. Packet count
# 2. Bytes transferred
# 3. Connection duration
# 4. Failed connection count