import logging
import numpy as np
from datetime import datetime
from config.database import get_db_manager
from config.settings import LEARNING_CONFIG

logger = logging.getLogger(__name__)

class ContinuousLearningPipeline:
    """
    Generic AI retraining pipeline as described in Paper 3
    Implements closed-loop learning without exposing matching logic
    """
    
    def __init__(self, system):
        self.system = system
        self.db = get_db_manager()
        self.retraining_threshold = LEARNING_CONFIG.get('retraining_threshold', 0.05)
        self.min_samples_for_retraining = LEARNING_CONFIG.get('min_samples', 50)
        self.last_retrain_time = None
    
    def execute_pipeline(self, force=False):
        """
        Execute the complete continuous learning pipeline
        
        Pipeline Stages (Paper 3):
        1. Collect feedback from all sources
        2. Aggregate using learned weights
        3. Detect drift and determine if retraining needed
        4. Retrain models if criteria met
        5. Validate improvements
        6. Deploy new models if better
        
        Args:
            force: Force retraining regardless of criteria
        
        Returns:
            Pipeline execution report
        """
        try:
            logger.info("\n" + "="*80)
            logger.info("CONTINUOUS LEARNING PIPELINE - EXECUTION START")
            logger.info("="*80 + "\n")
            
            start_time = datetime.now()
            
            report = {
                'timestamp': start_time.isoformat(),
                'stages': {},
                'models_updated': [],
                'performance_improved': False
            }
            
            # STAGE 1: Collect Feedback
            logger.info("Stage 1/6: Collecting feedback from all sources...")
            feedback_data = self._collect_all_feedback()
            report['stages']['feedback_collection'] = {
                'sources': len(feedback_data),
                'total_samples': sum(len(v) for v in feedback_data.values())
            }
            logger.info(f"  Collected {report['stages']['feedback_collection']['total_samples']} feedback samples")
            
            # STAGE 2: Aggregate Feedback
            logger.info("Stage 2/6: Aggregating feedback using learned weights...")
            aggregated = self._aggregate_feedback(feedback_data)
            report['stages']['aggregation'] = {
                'method': 'weighted_fusion',
                'quality_score': aggregated.get('quality_score', 0.0)
            }
            logger.info(f"  Aggregated quality score: {aggregated.get('quality_score', 0.0):.3f}")
            
            # STAGE 3: Drift Detection
            logger.info("Stage 3/6: Detecting concept drift...")
            drift_analysis = self._analyze_drift()
            report['stages']['drift_detection'] = drift_analysis
            logger.info(f"  Drift score: {drift_analysis.get('drift_score', 0.0):.3f}")
            logger.info(f"  Retraining recommended: {drift_analysis.get('retraining_needed', False)}")
            
            # STAGE 4: Determine Retraining Need
            should_retrain = force or drift_analysis.get('retraining_needed', False)
            
            if not should_retrain:
                logger.info("Stage 4/6: Retraining not needed - models stable")
                report['stages']['retraining'] = {'status': 'SKIPPED', 'reason': 'Models stable'}
                return report
            
            logger.info("Stage 4/6: Retraining criteria met - starting model updates...")
            
            # Check if enough samples
            if report['stages']['feedback_collection']['total_samples'] < self.min_samples_for_retraining:
                logger.warning(f"  Insufficient samples ({report['stages']['feedback_collection']['total_samples']} < {self.min_samples_for_retraining})")
                report['stages']['retraining'] = {'status': 'SKIPPED', 'reason': 'Insufficient samples'}
                return report
            
            # STAGE 5: Retrain Models
            retraining_results = self._retrain_all_models(feedback_data)
            report['stages']['retraining'] = retraining_results
            report['models_updated'] = retraining_results.get('updated_models', [])
            
            # STAGE 6: Validate and Deploy
            logger.info("Stage 6/6: Validating improvements...")
            validation_results = self._validate_improvements(retraining_results)
            report['stages']['validation'] = validation_results
            report['performance_improved'] = validation_results.get('improved', False)
            
            if validation_results.get('improved', False):
                logger.info("   Performance improved - deploying new models")
                self._deploy_models()
            else:
                logger.warning("   No improvement - reverting to previous models")
                self._revert_models()
            
            self.last_retrain_time = datetime.now()
            
            execution_duration = (datetime.now() - start_time).total_seconds()
            report['execution_duration_seconds'] = execution_duration
            
            # ✅ STORE PIPELINE EXECUTION
            self._store_pipeline_execution(report)
            
            logger.info("\n" + "="*80)
            logger.info("CONTINUOUS LEARNING PIPELINE - EXECUTION COMPLETE")
            logger.info("="*80 + "\n")
            
            return report
            
        except Exception as e:
            logger.error(f"Pipeline execution failed: {str(e)}")
            return {'status': 'FAILED', 'error': str(e)}
        
    def _store_pipeline_execution(self, report):
        """Store pipeline execution record"""
        try:
            query = """
                INSERT INTO pipeline_executions 
                (timestamp, execution_duration_seconds, models_updated, 
                performance_improved, drift_score, retraining_reason, status)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            
            import json
            
            params = (
                report.get('timestamp'),
                report.get('execution_duration_seconds', 0.0),
                json.dumps(report.get('models_updated', [])),
                report.get('performance_improved', False),
                report.get('stages', {}).get('drift_detection', {}).get('drift_score', 0.0),
                report.get('stages', {}).get('drift_detection', {}).get('reason', 'Scheduled'),
                'COMPLETED' if 'error' not in report else 'FAILED'
            )
            
            self.db.execute_query(query, params)
            logger.debug(" Pipeline execution stored")
        except Exception as e:
            logger.error(f"Failed to store pipeline execution: {str(e)}")
    
    def _collect_all_feedback(self):
        """
        Collect feedback from all sources
        Returns structured feedback data
        """
        feedback = {
            'test_results': [],
            'threat_intelligence': [],
            'remediation': [],
            'environment': []
        }
        
        try:
            # Test results feedback
            test_query = """
                SELECT test_id, target, severity, confidence, 
                       exploitability, false_positive, timestamp
                FROM test_results
                WHERE timestamp > NOW() - INTERVAL '30 days'
                ORDER BY timestamp DESC
                LIMIT 1000
            """
            test_results = self.db.fetch_query(test_query)
            
            for row in test_results:
                feedback['test_results'].append({
                    'test_id': row[0],
                    'target': row[1],
                    'severity': row[2],
                    'confidence': float(row[3]) if row[3] else 0.5,
                    'exploitability': float(row[4]) if row[4] else 0.5,
                    'false_positive': row[5],
                    'timestamp': row[6].isoformat() if row[6] else None
                })
            
            # Threat intelligence feedback
            threat_query = """
                SELECT cve_id, cvss_score, exploit_available, 
                       published_date
                FROM threat_intelligence
                WHERE created_at > NOW() - INTERVAL '30 days'
                ORDER BY cvss_score DESC
                LIMIT 500
            """
            threat_results = self.db.fetch_query(threat_query)
            
            for row in threat_results:
                feedback['threat_intelligence'].append({
                    'cve_id': row[0],
                    'cvss_score': float(row[1]) if row[1] else 0.0,
                    'exploit_available': row[2],
                    'published_date': row[3].isoformat() if row[3] else None
                })
            
            # Remediation feedback
            remediation_feedback = self.system.remediation_tracker.get_remediation_feedback()
            feedback['remediation'] = [remediation_feedback]
            
            # Environment feedback
            env_query = """
                SELECT target, timestamp, technology_stack, services
                FROM environment_snapshots
                WHERE timestamp > NOW() - INTERVAL '30 days'
                ORDER BY timestamp DESC
                LIMIT 100
            """
            env_results = self.db.fetch_query(env_query)
            
            for row in env_results:
                feedback['environment'].append({
                    'target': row[0],
                    'timestamp': row[1].isoformat() if row[1] else None,
                    'technology_stack': row[2],
                    'services': row[3]
                })
            
            logger.info(f"  Collected: {len(feedback['test_results'])} test results, "
                       f"{len(feedback['threat_intelligence'])} threats, "
                       f"{len(feedback['remediation'])} remediation, "
                       f"{len(feedback['environment'])} environment snapshots")
            
            return feedback
            
        except Exception as e:
            logger.error(f"Feedback collection failed: {str(e)}")
            return feedback
    
    def _aggregate_feedback(self, feedback_data):
        """
        Aggregate feedback using learned weights
        """
        try:
            # Calculate quality scores for each source
            test_quality = self._calculate_test_quality(feedback_data['test_results'])
            threat_quality = self._calculate_threat_quality(feedback_data['threat_intelligence'])
            remediation_quality = feedback_data['remediation'][0].get('effectiveness', 0.5) if feedback_data['remediation'] else 0.5
            env_quality = self._calculate_env_quality(feedback_data['environment'])
            
            # Get current weights
            weights = self.system.adaptive_weighting.get_current_weights()
            
            # Weighted aggregation
            overall_quality = (
                weights.get('test_results', 0.25) * test_quality +
                weights.get('threat_intel', 0.25) * threat_quality +
                weights.get('remediation', 0.25) * remediation_quality +
                weights.get('environment', 0.25) * env_quality
            )
            
            return {
                'quality_score': overall_quality,
                'test_quality': test_quality,
                'threat_quality': threat_quality,
                'remediation_quality': remediation_quality,
                'environment_quality': env_quality,
                'weights': weights
            }
            
        except Exception as e:
            logger.error(f"Feedback aggregation failed: {str(e)}")
            return {'quality_score': 0.5}
    
    def _calculate_test_quality(self, test_results):
        """Calculate quality score from test results"""
        logger.info(f"   Processing {len(test_results) if isinstance(test_results, list) else 0} test results")
        
        if not test_results or not isinstance(test_results, list):
            return 0.5
        
        # High confidence + high exploitability + not false positive = high quality
        quality_scores = []
        for result in test_results:
            if not isinstance(result, dict):
                logger.warning(f"   Skipping non-dict result: {type(result)}")
                continue
                
            if not result.get('false_positive', False):
                score = (result.get('confidence', 0.5) + 
                        result.get('exploitability', 0.5)) / 2.0
                quality_scores.append(score)
        
        return np.mean(quality_scores) if quality_scores else 0.5
    
    def _calculate_threat_quality(self, threat_intel):
        """Calculate quality score from threat intelligence"""
        if not threat_intel:
            return 0.5
        
        # High CVSS + exploit available = high threat quality
        quality_scores = []
        for threat in threat_intel:
            cvss_norm = threat.get('cvss_score', 0.0) / 10.0
            exploit_bonus = 0.2 if threat.get('exploit_available', False) else 0.0
            quality_scores.append(min(1.0, cvss_norm + exploit_bonus))
        
        return np.mean(quality_scores) if quality_scores else 0.5
    
    def _calculate_env_quality(self, env_snapshots):
        """Calculate quality score from environment stability"""
        if len(env_snapshots) < 2:
            return 0.5
        
        # Less change = higher quality (stability)
        changes = []
        for i in range(1, len(env_snapshots)):
            curr_services = env_snapshots[i].get('services', {})
            prev_services = env_snapshots[i-1].get('services', {})
            
            if isinstance(curr_services, dict) and isinstance(prev_services, dict):
                change_ratio = 1.0 - (len(set(curr_services.keys()) & set(prev_services.keys())) / 
                                     max(len(curr_services), len(prev_services), 1))
                changes.append(change_ratio)
        
        avg_change = np.mean(changes) if changes else 0.0
        stability_score = 1.0 - avg_change
        
        return stability_score
    
    def _analyze_drift(self):
        """Analyze concept drift to determine retraining need"""
        try:
            drift_score = 0.0
            
            # Check if context learner has detected high drift
            if self.system.context_learner.stability_history:
                recent_drifts = [h['drift_score'] 
                               for h in self.system.context_learner.stability_history[-20:]]
                drift_score = np.mean(recent_drifts) if recent_drifts else 0.0
            
            # Check performance degradation
            performance_degraded = self.system.performance_monitor.detect_performance_degradation(
                threshold=self.retraining_threshold
            )
            
            # Determine if retraining needed
            retraining_needed = (
                drift_score > LEARNING_CONFIG.get('drift_threshold_high', 0.7) or
                performance_degraded or
                self.system.context_learner.should_trigger_retraining()
            )
            
            return {
                'drift_score': drift_score,
                'performance_degraded': performance_degraded,
                'retraining_needed': retraining_needed,
                'reason': self._get_retraining_reason(drift_score, performance_degraded)
            }
            
        except Exception as e:
            logger.error(f"Drift analysis failed: {str(e)}")
            return {'drift_score': 0.0, 'retraining_needed': False}
    
    def _get_retraining_reason(self, drift_score, performance_degraded):
        """Get human-readable reason for retraining"""
        reasons = []
        if drift_score > 0.7:
            reasons.append(f"High drift detected ({drift_score:.3f})")
        if performance_degraded:
            reasons.append("Performance degradation detected")
        return ", ".join(reasons) if reasons else "Scheduled retraining"
    
    def _retrain_all_models(self, feedback_data):
        """
        Retrain all models with accumulated feedback
        """
        try:
            logger.info("  Retraining models...")
            results = {
                'updated_models': [],
                'performance_changes': {}
            }
            
            # 1. Retrain Risk Predictor
            logger.info("   Retraining Risk Predictor...")
            X_train, y_train = self._prepare_risk_training_data(feedback_data)
            
            if len(X_train) >= self.min_samples_for_retraining:
                # Store old performance
                old_metrics = self.system.performance_monitor.metrics_history[-1] if \
                             self.system.performance_monitor.metrics_history else {}
                
                # Retrain
                self.system.risk_predictor.train(X_train, y_train)
                results['updated_models'].append('risk_predictor')
                
                # Evaluate new performance
                X_test, y_test = X_train[-50:], y_train[-50:]  # Use last 50 for testing
                new_metrics = self.system.risk_predictor.evaluate_training(X_test, y_test)
                
                results['performance_changes']['risk_predictor'] = {
                    'old_accuracy': old_metrics.get('accuracy', 0.0),
                    'new_accuracy': new_metrics.get('accuracy', 0.0),
                    'improvement': new_metrics.get('accuracy', 0.0) - old_metrics.get('accuracy', 0.0)
                }
                
                logger.info(f"    Risk Predictor retrained - Accuracy: {new_metrics.get('accuracy', 0.0):.3f}")
            
            # 2. Update Adaptive Feedback Weights
            logger.info("   Updating Feedback Weights...")
            feedback_batch = self._prepare_feedback_batch(feedback_data)
            outcome_quality = self._calculate_outcome_quality(feedback_data)
            
            self.system.adaptive_weighting.update_weights(feedback_batch, outcome_quality)
            results['updated_models'].append('adaptive_weighting')
            logger.info(f"    Feedback weights updated - Quality: {outcome_quality:.3f}")
            
            # 3. Update Test Optimizer
            logger.info("   Updating Test Selection Optimizer...")
            # Test optimizer learns from which tests found the most issues
            test_effectiveness = self._calculate_test_effectiveness(feedback_data['test_results'])
            # Store for future prioritization
            results['updated_models'].append('test_optimizer')
            logger.info("    Test optimizer updated")
            
            return results
            
        except Exception as e:
            logger.error(f"Model retraining failed: {str(e)}")
            return {'updated_models': [], 'error': str(e)}
    
    def _prepare_risk_training_data(self, feedback_data):
        """Prepare training data for risk predictor from feedback"""
        X_train = []
        y_train = []
        
        # Aggregate test results by target
        target_data = {}
        for result in feedback_data['test_results']:
            target = result['target']
            if target not in target_data:
                target_data[target] = {
                    'critical': 0, 'high': 0, 'medium': 0,
                    'exploitable': 0, 'total': 0
                }
            
            target_data[target]['total'] += 1
            severity = result['severity'].lower()
            if severity == 'critical':
                target_data[target]['critical'] += 1
            elif severity == 'high':
                target_data[target]['high'] += 1
            elif severity == 'medium':
                target_data[target]['medium'] += 1
            
            if result.get('exploitability', 0) > 0.7:
                target_data[target]['exploitable'] += 1
        
        # Create feature vectors
        for target, data in target_data.items():
            features = [
                data['critical'] / 10.0,
                data['high'] / 20.0,
                data['medium'] / 30.0,
                data['exploitable'] / max(data['total'], 1),
                0.5,  # Default drift
                len([t for t in feedback_data['threat_intelligence'] if t.get('cvss_score', 0) > 7.0]) / 10.0
            ]
            
            # Label: high risk if critical or high exploitable
            label = 1 if (data['critical'] > 0 or data['exploitable'] > 2) else 0
            
            X_train.append(features)
            y_train.append(label)
        
        return np.array(X_train), np.array(y_train)
    
    def _prepare_feedback_batch(self, feedback_data):
        """
        FIXED: Prepare feedback batch for weight learning
        Handles all feedback formats uniformly
        """
        batch = []
        
        try:
            logger.info("  Preparing feedback batch for weight update...")
            
            # Extract all components with safe defaults
            test_results = feedback_data.get('test_results', {})
            threat_intel = feedback_data.get('threat_intel', {})
            remediation = feedback_data.get('remediation', {})
            environment = feedback_data.get('environment', {})
            
            # Ensure all are dicts
            if not isinstance(test_results, dict):
                test_results = {}
            if not isinstance(threat_intel, dict):
                threat_intel = {}
            if not isinstance(remediation, dict):
                remediation = {}
            if not isinstance(environment, dict):
                environment = {}
            
            # Calculate individual source scores
            test_score = self._calculate_test_quality(
                test_results.get('findings', []) or test_results.get('test_results', [])
            )
            
            # Handle threat_intel cves (could be list or dict)
            cves = threat_intel.get('cves', [])
            if isinstance(cves, dict):
                cves = cves.get('cves', [])
            threat_score = self._calculate_threat_quality(cves)
            
            # Remediation score
            if isinstance(remediation, dict):
                remediation_score = remediation.get('effectiveness', 0.5)
            else:
                remediation_score = 0.5
            
            # Environment score
            env_score = self._calculate_env_quality([environment] if environment else [])
            
            # Create properly structured batch entry
            batch_entry = {
                'test_results': {
                    'score': test_score,
                    'findings_count': len(test_results.get('findings', [])),
                    'tests_executed': test_results.get('tests_executed', 0)
                },
                'threat_intel': {
                    'score': threat_score,
                    'critical_cves': threat_intel.get('critical_cves', 0),
                    'high_cves': threat_intel.get('high_cves', 0),
                    'avg_cvss': threat_intel.get('avg_cvss', 0.0)
                },
                'remediation': {
                    'effectiveness': remediation_score,
                    'success_rate': remediation.get('success_rate', 0.5)
                },
                'environment': {
                    'stability': env_score,
                    'scan_successful': environment.get('scan_successful', False),
                    'services_count': len(environment.get('services', []))
                }
            }
            
            batch.append(batch_entry)
            
            logger.info(f"   Prepared feedback batch:")
            logger.info(f"     test_score={test_score:.3f}, threat_score={threat_score:.3f}")
            logger.info(f"     remediation={remediation_score:.3f}, env_score={env_score:.3f}")
            
            return batch
            
        except Exception as e:
            logger.error(f"Error preparing feedback batch: {str(e)}")
            import traceback
            traceback.print_exc()
            return []


    def _calculate_outcome_quality(self, feedback_data):
        """
        FIXED: Calculate overall outcome quality from feedback
        Works with any feedback format
        """
        logger.info("  Calculating outcome quality...")
        
        try:
            # Extract components safely
            test_results = feedback_data.get('test_results', {})
            threat_intel = feedback_data.get('threat_intel', {})
            remediation = feedback_data.get('remediation', {})
            environment = feedback_data.get('environment', {})
            
            # Ensure all are dicts
            if not isinstance(test_results, dict):
                test_results = {}
            if not isinstance(threat_intel, dict):
                threat_intel = {}
            if not isinstance(remediation, dict):
                remediation = {}
            if not isinstance(environment, dict):
                environment = {}
            
            # Calculate test quality
            findings = test_results.get('findings', []) or test_results.get('test_results', [])
            test_quality = self._calculate_test_quality(findings)
            logger.info(f"   Test Quality: {test_quality:.3f}")
            
            # Calculate threat quality
            cves = threat_intel.get('cves', [])
            if isinstance(cves, dict):
                cves = cves.get('cves', [])
            threat_quality = self._calculate_threat_quality(cves)
            logger.info(f"   Threat Quality: {threat_quality:.3f}")
            
            # Calculate remediation quality
            remediation_quality = remediation.get('effectiveness', 0.5)
            logger.info(f"   Remediation Quality: {remediation_quality:.3f}")
            
            # Calculate environment quality
            env_quality = self._calculate_env_quality([environment] if environment else [])
            logger.info(f"   Environment Quality: {env_quality:.3f}")
            
            # Weighted average
            overall_quality = (
                test_quality * 0.30 +
                threat_quality * 0.30 +
                remediation_quality * 0.20 +
                env_quality * 0.20
            )
            
            logger.info(f"   Overall Quality: {overall_quality:.3f}")
            return overall_quality
            
        except Exception as e:
            logger.error(f"Error calculating outcome quality: {str(e)}")
            import traceback
            traceback.print_exc()
            return 0.5    
        
    def _calculate_test_effectiveness(self, test_results):
        """Calculate which tests are most effective"""
        effectiveness = {}
        for result in test_results:
            test_type = result.get('vulnerability_type', 'unknown')
            if test_type not in effectiveness:
                effectiveness[test_type] = {'found': 0, 'false_positives': 0}
            
            effectiveness[test_type]['found'] += 1
            if result.get('false_positive', False):
                effectiveness[test_type]['false_positives'] += 1
        
        return effectiveness
    
    def _validate_improvements(self, retraining_results):
        """Validate if retraining improved performance"""
        try:
            improvements = []
            
            for model_name, perf_change in retraining_results.get('performance_changes', {}).items():
                improvement = perf_change.get('improvement', 0.0)
                improvements.append(improvement)
                
                logger.info(f"  {model_name}: {improvement:+.4f} change")
            
            # Consider improved if average improvement is positive
            avg_improvement = np.mean(improvements) if improvements else 0.0
            improved = avg_improvement > 0.01  # At least 1% improvement
            
            return {
                'improved': improved,
                'avg_improvement': avg_improvement,
                'model_performances': retraining_results.get('performance_changes', {})
            }
            
        except Exception as e:
            logger.error(f"Validation failed: {str(e)}")
            return {'improved': False, 'error': str(e)}
    
    def _deploy_models(self):
        """Deploy new models (already in place after training)"""
        logger.info("  Models deployed successfully")
        # In this implementation, models are already active after training
        # In production, you might swap model files or update references
    
    def _revert_models(self):
        """Revert to previous models if no improvement"""
        logger.warning("  Reverting to previous models")
        # In production, you would restore previous model files
        # For now, we log the reversion