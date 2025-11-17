import numpy as np
import logging
from datetime import datetime
from config.database import get_db_manager
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import RandomForestRegressor
import json

logger = logging.getLogger(__name__)

class AdaptiveFeedbackWeighting:
    """
    Meta-learner that determines optimal feedback source weights
    Learns which feedback sources lead to better decisions over time
    """

    def __init__(self):
        self.db = get_db_manager()
        self.feedback_sources = {
            'test_results': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'threat_intel': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'remediation': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'environment': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0}
        }

        self.meta_model = RandomForestRegressor(n_estimators=100, random_state=42)
        self.scaler = StandardScaler()
        self.training_history = []
        self.feedback_accumulator = []
        self.total_updates = 0

    def update_weights(self, feedback_batch, outcome_quality):
        """
        Learns which feedback sources led to better decisions

        Args:
            feedback_batch: List of feedback dictionaries with sources
            outcome_quality: Quality metric of predictions using this feedback (0-1)

        Returns:
            Updated weights dictionary
        """
        try:
            # FIXED: Handle both string and dict inputs
            if not isinstance(feedback_batch, list):
                feedback_batch = [feedback_batch]
            
            # Accumulate feedback - extract only the relevant source fields
            for feedback in feedback_batch:
                # FIXED: Parse string feedback if needed
                if isinstance(feedback, str):
                    try:
                        feedback = json.loads(feedback)
                    except json.JSONDecodeError:
                        logger.warning(f"Could not parse feedback string: {feedback}")
                        continue
                
                # Ensure feedback is a dict
                if not isinstance(feedback, dict):
                    logger.warning(f"Feedback is not a dict: {type(feedback)}")
                    continue
                
                # FIXED: Extract only the feedback sources we care about
                extracted_feedback = {
                    'test_results': feedback.get('test_results', {}),
                    'threat_intel': feedback.get('threat_intel', {}),
                    'remediation': feedback.get('remediation', {}),
                    'environment': feedback.get('environment', {})
                }
                
                self.feedback_accumulator.append({
                    'feedback': extracted_feedback,
                    'outcome_quality': outcome_quality,
                    'timestamp': datetime.now().isoformat()
                })

            min_samples = 1

            if len(self.feedback_accumulator) < min_samples:
                logger.debug(f"[INFO] Accumulated {len(self.feedback_accumulator)} feedback samples (need {min_samples} to train)")
                return self.feedback_sources

            # Prepare training data from accumulated feedback
            X_train = []
            y_train = []

            for fb_entry in self.feedback_accumulator:
                try:
                    features = self._extract_feedback_features(fb_entry['feedback'])
                    X_train.append(features)
                    y_train.append(fb_entry['outcome_quality'])
                except Exception as e:
                    logger.warning(f"Could not extract features from feedback: {e}")
                    continue

            if len(X_train) == 0:
                logger.warning("No valid training samples after feature extraction")
                return self.feedback_sources

            X_train = np.array(X_train)
            y_train = np.array(y_train)

            # Handle single sample case
            if len(X_train) == 1:
                features = X_train[0]
                quality = y_train[0]

                total_importance = np.sum(features[:4])

                if total_importance > 0:
                    source_names = list(self.feedback_sources.keys())
                    for i, source in enumerate(source_names):
                        new_weight = (features[i] / total_importance) * quality
                        current_weight = self.feedback_sources[source]['weight']
                        self.feedback_sources[source]['weight'] = 0.8 * current_weight + 0.2 * new_weight
                        self.feedback_sources[source]['importance'] = features[i]

                logger.info(f"[OK] Updated feedback weights using single sample. Quality: {quality:.3f}")

            else:
                # Multiple samples - use full model training
                X_scaled = self.scaler.fit_transform(X_train)
                self.meta_model.fit(X_scaled, y_train)

                importances = self.meta_model.feature_importances_
                source_names = list(self.feedback_sources.keys())

                total_importance = np.sum(importances[:4])

                if total_importance > 0:
                    for i, source in enumerate(source_names):
                        new_weight = importances[i] / total_importance
                        current_weight = self.feedback_sources[source]['weight']
                        self.feedback_sources[source]['weight'] = 0.7 * current_weight + 0.3 * new_weight
                        self.feedback_sources[source]['importance'] = importances[i]

                avg_quality = np.mean(y_train)
                logger.info(f"[OK] Updated feedback weights using {len(X_train)} samples. Avg quality: {avg_quality:.3f}")

            # Normalize weights to sum to 1
            total_weight = sum(s['weight'] for s in self.feedback_sources.values())
            if total_weight > 0:
                for source in self.feedback_sources:
                    self.feedback_sources[source]['weight'] /= total_weight

            # Store update in history
            self.training_history.append({
                'timestamp': datetime.now().isoformat(),
                'outcome_quality': np.mean(y_train),
                'samples_used': len(X_train),
                'weights': dict(self.feedback_sources)
            })

            self.total_updates += 1
            self.feedback_accumulator = []

            # Store update in database
            self._store_weight_update()

            # Log updated weights
            logger.info("Current weights:")
            for source, data in self.feedback_sources.items():
                logger.info(f"  {source}: {data['weight']:.4f}")

            self._store_feedback_samples(feedback_batch, outcome_quality)

            return self.feedback_sources

        except Exception as e:
            logger.error(f"Error updating feedback weights: {str(e)}")
            import traceback
            traceback.print_exc()
            return self.feedback_sources
        
    def _store_feedback_samples(self, feedback_batch, outcome_quality):
        """Store feedback samples in database for analysis"""
        try:
            for feedback in feedback_batch:
                # FIXED: Handle string feedback
                if isinstance(feedback, str):
                    try:
                        feedback = json.loads(feedback)
                    except json.JSONDecodeError:
                        continue
                
                if not isinstance(feedback, dict):
                    continue
                
                for source, data in feedback.items():
                    query = """
                        INSERT INTO feedback_samples 
                        (timestamp, source, data, weight, confidence, outcome_quality)
                        VALUES (%s, %s, %s::json, %s, %s, %s)
                    """

                    params = (
                        datetime.now().isoformat(),
                        source,
                        json.dumps(data, ensure_ascii=False),
                        self.feedback_sources.get(source, {}).get('weight', 0.25),
                        self.feedback_sources.get(source, {}).get('confidence', 0.5),
                        outcome_quality
                    )

                    self.db.execute_query(query, params)

            logger.debug(f"Stored {len(feedback_batch)} feedback samples")

        except Exception as e:
            logger.error(f"Failed to store feedback samples: {str(e)}")

    def weighted_feedback_fusion(self, raw_feedback):
        """
        Combines multiple feedback sources with learned weights

        Args:
            raw_feedback: Dictionary with keys matching feedback_sources

        Returns:
            Fused feedback dictionary with weights applied
        """
        fused = {}
        total_weight = 0
        weighted_confidence = 0

        try:
            for source, data in raw_feedback.items():
                if source in self.feedback_sources:
                    weight = self.feedback_sources[source]['weight']
                    confidence = self.feedback_sources[source]['confidence']

                    weighted_data = self._apply_weight(data, weight, confidence)
                    fused[source] = weighted_data

                    total_weight += weight
                    weighted_confidence += weight * confidence

            if total_weight > 0:
                fused['total_weight'] = total_weight
                fused['fused_confidence'] = weighted_confidence / total_weight

            logger.debug(f"Fused feedback from {len(fused)} sources")

            return fused

        except Exception as e:
            logger.error(f"Error fusing feedback: {str(e)}")
            return raw_feedback

    def _extract_feedback_features(self, feedback):
        """Extract numerical features from feedback for meta-learning"""
        # FIXED: Add type checking and default handling
        if not isinstance(feedback, dict):
            logger.warning(f"Expected dict for feedback, got {type(feedback)}")
            return [0.5, 0.5, 0.5, 0.5, 0.25, 0.25]
        
        features = []

        # Safely extract nested values with defaults
        test_results = feedback.get('test_results', {})
        threat_intel = feedback.get('threat_intel', {})
        remediation = feedback.get('remediation', {})
        environment = feedback.get('environment', {})
        
        # FIXED: Calculate meaningful scores from the actual data structure
        # For test_results: use number of findings and test completion
        if isinstance(test_results, dict):
            findings_count = len(test_results.get('findings', []))
            tests_executed = test_results.get('tests_executed', 0)
            test_score = 1.0 - min(findings_count / max(tests_executed, 1), 1.0) if tests_executed > 0 else 0.5
        else:
            test_score = 0.5
        
        # For threat_intel: use CVE count and severity
        if isinstance(threat_intel, dict):
            cves = threat_intel.get('cves', [])
            critical_cves = threat_intel.get('critical_cves', 0)
            high_cves = threat_intel.get('high_cves', 0)
            total_serious = critical_cves + high_cves
            threat_score = 1.0 - min(total_serious / max(len(cves), 1), 1.0) if cves else 0.5
        else:
            threat_score = 0.5
        
        # For remediation: use effectiveness if available
        if isinstance(remediation, dict):
            remediation_score = remediation.get('effectiveness', 0.5)
        else:
            remediation_score = 0.5
        
        # For environment: use scan success and security headers
        if isinstance(environment, dict):
            scan_successful = environment.get('scan_successful', False)
            security_headers = environment.get('security_headers', {})
            headers_set = sum(1 for v in security_headers.values() if v and v != 'Not Set') if isinstance(security_headers, dict) else 0
            env_stability = (0.5 if scan_successful else 0.0) + (headers_set / 8.0)  # Normalize by ~4 common headers
            env_stability = min(env_stability, 1.0)
        else:
            env_stability = 0.5

        features.extend([
            test_score,
            threat_score,
            remediation_score,
            env_stability,
            test_score * threat_score,
            test_score * remediation_score,
        ])

        return features

    def _apply_weight(self, data, weight, confidence):
        """Apply weight and confidence to feedback data"""
        if isinstance(data, dict):
            weighted_data = data.copy()
            weighted_data['applied_weight'] = weight
            weighted_data['applied_confidence'] = confidence
            return weighted_data
        elif isinstance(data, (int, float)):
            return data * weight
        else:
            return data

    def _store_weight_update(self):
        """Store weight update in database"""
        try:
            query = """
            INSERT INTO learning_history 
            (timestamp, model_version, feedback_weights, learning_rate, performance_metrics)
            VALUES (%s, %s, %s, %s, %s)
            """

            params = (
                datetime.now().isoformat(),
                '1.0',
                json.dumps(self.feedback_sources),
                0.01,
                str({})
            )

            self.db.execute_query(query, params)
            logger.debug("Stored weight update in database")

        except Exception as e:
            logger.debug(f"Could not store weight update: {str(e)}")

    def get_weight_history(self, limit=100):
        """Get history of weight updates"""
        try:
            query = """
            SELECT * FROM learning_history
            ORDER BY timestamp DESC
            LIMIT %s
            """
            results = self.db.fetch_query(query, (limit,))
            return results
        except Exception as e:
            logger.error(f"Error fetching weight history: {str(e)}")
            return []

    def reset_weights(self):
        """Reset weights to initial state"""
        self.feedback_sources = {
            'test_results': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'threat_intel': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'remediation': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0},
            'environment': {'weight': 0.25, 'confidence': 0.5, 'importance': 0.0}
        }
        self.feedback_accumulator = []
        self.total_updates = 0
        logger.info("[OK] Feedback weights reset to initial values")

    def get_current_weights(self):
        """Get current weights as dictionary"""
        return {
            source: data['weight']
            for source, data in self.feedback_sources.items()
        }

    def get_accumulator_status(self):
        """Get feedback accumulation status"""
        return {
            'accumulated_samples': len(self.feedback_accumulator),
            'min_samples_needed': 1,
            'ready_to_train': len(self.feedback_accumulator) >= 1,
            'total_updates': self.total_updates
        }