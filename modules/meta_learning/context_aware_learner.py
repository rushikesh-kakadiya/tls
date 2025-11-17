# modules/meta_learning/context_aware_learner.py
import logging
from datetime import datetime
from config.database import get_db_manager
from config.settings import LEARNING_CONFIG
from modules.meta_learning.drift_detection import DriftDetector
import json

logger = logging.getLogger(__name__)


class ContextAwareLearner:
    """
    Adjusts learning aggressiveness based on environment stability
    High drift  learn faster (environment changed)
    Low drift  learn slower (stable, avoid overfit)
    """

    def __init__(self):
        self.db = get_db_manager()
        self.drift_detector = DriftDetector()

        self.learning_rate = LEARNING_CONFIG["initial_learning_rate"]
        self.max_learning_rate = LEARNING_CONFIG["max_learning_rate"]
        self.min_learning_rate = LEARNING_CONFIG["min_learning_rate"]

        self.drift_threshold_high = LEARNING_CONFIG["drift_threshold_high"]
        self.drift_threshold_moderate = LEARNING_CONFIG["drift_threshold_moderate"]

        self.stability_history = []
        self.learning_rate_history = []

    def detect_environment_change(self, current_state, historical_states):
        """
        Quantifies how much the environment has changed

        Args:
            current_state: Current measurements (dict or list)
            historical_states: List of previous measurements

        Returns:
            drift_score: 0-1 value indicating change magnitude
        """
        try:
            drift_score = self.drift_detector.compute_drift(
                current_state, historical_states, method="ks_test"
            )

            self.stability_history.append(
                {
                    "timestamp": datetime.now().isoformat(),
                    "drift_score": drift_score,
                    "stability": 1.0 - drift_score,
                }
            )

            logger.info(f"Environment drift detected: {drift_score:.3f}")
            return drift_score

        except Exception as e:
            logger.error(f"Error detecting environment change: {str(e)}")
            return 0.0

    def adapt_learning_rate(self, drift_score):
        """
        Dynamically adjusts learning rate based on drift score

        Args:
            drift_score: Magnitude of environment change (0-1)

        Returns:
            Adjusted learning rate
        """
        try:
            if drift_score > self.drift_threshold_high:
                # Major change: learn aggressively
                new_learning_rate = self.max_learning_rate
                change_description = "MAJOR CHANGE - Aggressive learning"

            elif drift_score > self.drift_threshold_moderate:
                # Moderate change: balanced learning
                new_learning_rate = (
                    self.min_learning_rate
                    + (self.max_learning_rate - self.min_learning_rate) * 0.5
                )
                change_description = "MODERATE CHANGE - Balanced learning"

            else:
                # Stable: conservative learning
                new_learning_rate = self.min_learning_rate
                change_description = "STABLE - Conservative learning"

            # Smooth transition (don't jump too drastically)
            self.learning_rate = 0.7 * self.learning_rate + 0.3 * new_learning_rate

            # Ensure bounds
            self.learning_rate = max(
                self.min_learning_rate, min(self.learning_rate, self.max_learning_rate)
            )

            self.learning_rate_history.append(
                {
                    "timestamp": datetime.now().isoformat(),
                    "drift_score": drift_score,
                    "learning_rate": self.learning_rate,
                    "description": change_description,
                }
            )

            logger.info(f"{change_description} - LR: {self.learning_rate:.6f}")
            self._store_learning_rate_update(drift_score)

            return self.learning_rate

        except Exception as e:
            logger.error(f"Error adapting learning rate: {str(e)}")
            return self.learning_rate

    def adjust_batch_size(self, drift_score):
        """
        Adjusts batch size based on stability
        Higher drift  smaller batches (more frequent updates)
        Lower drift  larger batches (more stable training)

        Args:
            drift_score: Magnitude of environment change

        Returns:
            Adjusted batch size
        """
        base_batch_size = LEARNING_CONFIG["batch_size"]

        if drift_score > self.drift_threshold_high:
            batch_size = max(4, base_batch_size // 4)  # Smaller batches
        elif drift_score > self.drift_threshold_moderate:
            batch_size = base_batch_size // 2
        else:
            batch_size = base_batch_size

        logger.debug(f"Adjusted batch size to {batch_size} (drift: {drift_score:.3f})")
        return batch_size

    def get_stability_index(self):
        """Get overall stability index (0-1, higher is better)"""
        if not self.stability_history:
            return 1.0

        recent_drifts = [h["drift_score"] for h in self.stability_history[-100:]]

        avg_stability = 1.0 - np.mean(recent_drifts)
        return avg_stability

    def should_trigger_retraining(self):
        """
        Determines if full model retraining should be triggered

        Returns:
            Boolean indicating if retraining is recommended
        """
        try:
            if not self.stability_history:
                return False

            recent_drifts = [h["drift_score"] for h in self.stability_history[-50:]]

            if len(recent_drifts) < 10:
                return False

            avg_recent_drift = np.mean(recent_drifts)
            max_recent_drift = max(recent_drifts)

            # Trigger retraining if:
            # 1. Sudden spike in drift
            # 2. Sustained high drift
            # 3. Multiple drift events

            spike_detected = max_recent_drift > self.drift_threshold_high
            sustained_high = avg_recent_drift > self.drift_threshold_moderate
            high_drift_events = sum(1 for d in recent_drifts if d > 0.5) > 5

            should_retrain = spike_detected or sustained_high or high_drift_events

            if should_retrain:
                logger.warning("Retraining triggered due to high drift")

            return should_retrain

        except Exception as e:
            logger.error(f"Error checking retrain condition: {str(e)}")
            return False


    def _store_learning_rate_update(self, drift_score):
        """Store learning rate update in database"""
        try:
            query = """
                INSERT INTO learning_history 
                (timestamp, model_version, learning_rate, performance_metrics)
                VALUES (%s, %s, %s, %s)
            """

            params = (
                datetime.now().isoformat(),
                "1.0",
                self.learning_rate,
                json.dumps({"drift_score": drift_score}),  # ✅ proper JSON
            )

            self.db.execute_query(query, params)
        except Exception as e:
            logger.error(f"Error storing learning rate: {str(e)}")

    def reset(self):
        """Reset learner to initial state"""
        self.learning_rate = LEARNING_CONFIG["initial_learning_rate"]
        self.stability_history = []
        self.learning_rate_history = []
        logger.info("Context-aware learner reset")


# Import numpy for calculations
import numpy as np
