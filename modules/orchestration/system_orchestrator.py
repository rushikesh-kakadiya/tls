"""
INTEGRATED SYSTEM ORCHESTRATOR
Combines generic continuous learning with dynamic test integration
Paper 3 Implementation
"""

import logging
import numpy as np
from datetime import datetime
from config.database import get_db_manager
from modules.task_learning.test_selection_optimizer import DynamicTestOrchestrator

logger = logging.getLogger(__name__)


class SystemOrchestrator:
    """
    Central orchestrator implementing Paper 3's closed-loop learning
    
    Features:
    - Generic continuous learning framework integration
    - Dynamic test integration with free online tools
    - Multi-source feedback fusion
    - Adaptive weight learning
    - Drift-aware retraining
    - Test results feedback integration
    """

    def __init__(self, system):
        self.system = system
        self.db = get_db_manager()
        
        # State tracking
        self.state = {
            'last_scan': None,
            'last_drift': {'overall_drift': 0.0, 'severity': 'UNKNOWN'},
            'last_risk_prediction': {'risk_score': 0.5},
            'last_test_results': None,
            'learning_triggered': False
        }

        # Initialize dynamic test orchestrator
        try:
            
            self.dynamic_test_orchestrator = DynamicTestOrchestrator(config={
                'zap_url': 'http://localhost:8080',
                'zap_api_key': None
            })
            
            logger.info(" Dynamic test orchestrator initialized")
            
            # Log available providers
            available_tests = self.dynamic_test_orchestrator.get_available_tests()
            logger.info(f"Available test providers: {len(available_tests)}")
            for provider, info in available_tests.items():
                if info['available']:
                    logger.info(f"   {provider}: {', '.join(info['test_types'][:3])}...")
        
        except ImportError:
            logger.warning(" Dynamic test integrator not found, using static tests")
            self.dynamic_test_orchestrator = None
        
        # Feedback history for continuous learning
        self.feedback_history = []
        
        logger.info("System Orchestrator initialized with continuous learning")

    def run_complete_cycle(self, target):
        """
        Execute complete closed-loop learning cycle
        
        Paper 3 Implementation:
        1. Multi-source data collection
        2. Risk prediction with application features
        3. Drift detection with actual variance
        4. Dynamic test execution from free online tools
        5. Adaptive weight learning
        6. Risk adjustment based on findings
        7. Retraining decision
        """
        logger.info("\n" + "="*80)
        logger.info("ORCHESTRATOR: Running Complete Learning Cycle")
        logger.info("="*80)

        try:
            # ============================================================
            # STAGE 1: COLLECT ENVIRONMENT DATA
            # ============================================================
            logger.info("\n[STAGE 1/8] Collecting environment data...")
            env_data = self.system.environment_monitor.scan_technology_stack(target)
            self.state['env_data'] = env_data
            
            if not env_data.get('scan_successful'):
                logger.warning(" Environment scan partially failed - continuing with available data")

            # ============================================================
            # STAGE 2: COLLECT THREAT INTELLIGENCE
            # ============================================================
            logger.info("[STAGE 2/8] Collecting threat intelligence...")
            threat_data = self.system.threat_collector.collect_threats(target)
            self.state['threat_data'] = threat_data

            # ============================================================
            # STAGE 3: DETECT DRIFT WITH ACTUAL VARIANCE
            # ============================================================
            # Replace STAGE 3 in system_orchestrator.py (around line 73-95)

            # ============================================================
            # STAGE 3: DETECT DRIFT WITH ACTUAL VARIANCE (FIXED)
            # ============================================================
            logger.info("[STAGE 3/8] Detecting concept drift...")

            drift_state = {
                # Vulnerability metrics
                'critical_count': threat_data.get('critical_cves', 0),
                'high_count': threat_data.get('high_cves', 0),
                'medium_count': threat_data.get('medium_cves', 0),
                'recent_cves': len(threat_data.get('cves', [])),
                'avg_cvss_score': threat_data.get('avg_cvss', 0),
                
                # Service metrics
                'services': env_data.get('services', []),
                'open_ports': env_data.get('open_ports', []),
                'frameworks': env_data.get('frameworks', []),
                
                # Environment metrics
                'has_remote_ports': any(p in env_data.get('open_ports', []) 
                                    for p in [80, 443, 8080, 8443]),
                'missing_security_headers': sum(
                    1 for v in env_data.get('security_headers', {}).values()
                    if v == 'Not Set'
                ),
                'waf_detected': env_data.get('waf_detected', []),
                'ssl_error': env_data.get('ssl_error', False)
            }

            # FIX 1: Load historical samples for THIS SPECIFIC TARGET
            logger.info(f"Loading drift history for target: {target}")
            historical_samples = self._load_historical_drift_samples(target, limit=4)

            if historical_samples:
                logger.info(f" Found {len(historical_samples)} historical samples for {target}")
                # Replay historical samples to build drift history
                for i, hist_sample in enumerate(historical_samples, 1):
                    logger.debug(f"  Replaying sample {i}/{len(historical_samples)}")
                    # FIX: Pass target parameter!
                    self.system.drift_detector.compute_drift(hist_sample, target=target)
            else:
                logger.warning(f"No historical samples found for {target} - first scan")
                # Create a synthetic baseline for comparison
                logger.info("Creating synthetic baseline sample...")
                baseline_state = drift_state.copy()
                # Make baseline slightly "safer" than current state
                baseline_state['critical_count'] = max(0, baseline_state.get('critical_count', 0) - 1)
                baseline_state['high_count'] = max(0, baseline_state.get('high_count', 0) - 1)
                baseline_state['medium_count'] = max(0, baseline_state.get('medium_count', 0) - 1)
                # FIX: Pass target parameter!
                self.system.drift_detector.compute_drift(baseline_state, target=target)
                logger.info(f" Baseline sample created for {target}")

            # FIX 2: Now compute drift with current state AND TARGET PARAMETER
            logger.info(f"Computing drift for current state of {target}...")
            drift_result = self.system.drift_detector.compute_drift(drift_state, target=target)
            self.state['last_drift'] = drift_result

            # Verify we have enough samples now
            samples_count = drift_result.get('samples_in_window', 0)
            if samples_count >= 2:
                logger.info(f" Drift detection completed with {samples_count} samples")
                logger.info(f"   Overall Drift: {drift_result.get('overall_drift', 0):.3f}")
                logger.info(f"   Severity: {drift_result.get('severity', 'UNKNOWN')}")
            else:
                logger.error(f" STILL INSUFFICIENT SAMPLES: {samples_count}/2")
                logger.error("   This should not happen - check drift detector logic")

            # Emergency learning trigger for high drift
            if drift_result['severity'] in ['CRITICAL', 'HIGH']:
                logger.warning(f"High drift detected ({drift_result['severity']})")
                self._trigger_emergency_learning()



            # ============================================================
            # STAGE 4: PREDICT RISK WITH APPLICATION FEATURES
            # ============================================================
            logger.info("[STAGE 4/8] Predicting vulnerability risk...")
            
            risk_features = self._extract_application_risk_features(
                target, env_data, threat_data
            )
            
            risk_result = self.system.risk_predictor.predict(target, risk_features)
            self.state['last_risk_prediction'] = risk_result
            
            logger.info(f"Initial Risk Assessment: {risk_result.get('risk_level')} "
                       f"(score: {risk_result.get('risk_score', 0):.3f})")

            # ============================================================
            # STAGE 5: DYNAMIC TEST SELECTION
            # ============================================================
            logger.info("[STAGE 5/8] Selecting tests dynamically...")
            
            # Use dynamic test orchestrator if available
            if self.dynamic_test_orchestrator:
                logger.info("Using dynamic test providers (free online tools)")
            else:
                logger.info("Using static test optimizer")
                test_plan = self.system.test_optimizer.generate_plan(
                    target,
                    risk_score=risk_result.get('risk_score', 0.5),
                    drift_score=drift_result.get('overall_drift', 0.0),
                    threat_data=threat_data,
                    environment_data=env_data
                )
                self.state['test_plan'] = test_plan
                logger.info(f"Generated test plan: {len(test_plan)} tests selected")

            # ============================================================
            # STAGE 6: EXECUTE SECURITY TESTS (DYNAMIC)
            # ============================================================
            logger.info("[STAGE 6/8] Executing security tests...")
            
            if self.dynamic_test_orchestrator:
                # Use dynamic test execution with free online tools
                logger.info("Executing tests via dynamic test orchestrator...")
                test_results = self._execute_dynamic_tests(
                    target,
                    risk_result,
                    drift_result,
                    env_data,
                    threat_data
                )
            else:
                # Fallback to static test execution
                logger.info("Executing tests via static test orchestrator...")
                test_results = self.system.test_orchestrator.execute_security_tests(
                    target,
                    {
                        'test_plan': test_plan,
                        'expected_risk': risk_result.get('risk_level'),
                        'environment': env_data,
                        'threats': threat_data
                    }
                )
            
            self.state['last_test_results'] = test_results

            # ============================================================
            # STAGE 7: FEEDBACK INTEGRATION - RISK ADJUSTMENT
            # ============================================================
            logger.info("[STAGE 7/8] Integrating test feedback into risk assessment...")
            
            initial_risk = risk_result.get('risk_score', 0.5)
            adjusted_risk = self.update_risk_with_findings(initial_risk, test_results)
            
            # Update risk result with feedback
            risk_result['initial_risk_score'] = initial_risk
            risk_result['adjusted_risk_score'] = adjusted_risk
            risk_result['risk_score'] = adjusted_risk
            risk_result['adjustment_reason'] = 'test_findings_feedback'
            
            # Recalculate risk level
            if adjusted_risk >= 0.8:
                risk_result['risk_level'] = 'Critical'
            elif adjusted_risk >= 0.6:
                risk_result['risk_level'] = 'High'
            elif adjusted_risk >= 0.4:
                risk_result['risk_level'] = 'Medium'
            else:
                risk_result['risk_level'] = 'Low'
            
            logger.info(f" Risk adjusted: {risk_result['risk_level']} ({adjusted_risk:.3f})")
            if adjusted_risk != initial_risk:
                logger.info(f"  Change: {initial_risk:.3f} to {adjusted_risk:.3f} "
                          f"( {adjusted_risk - initial_risk:+.3f})")

            # ============================================================
            # STAGE 8: CONTINUOUS LEARNING - ADAPTIVE FEEDBACK FUSION
            # ============================================================
            logger.info("[STAGE 8/8] Running continuous learning cycle...")
            
            learning_triggered = self._run_continuous_learning_cycle(
                target,
                env_data,
                threat_data,
                drift_result,
                risk_result,
                test_results
            )
            
            self.state['learning_triggered'] = learning_triggered

            # ============================================================
            # GENERATE CYCLE REPORT
            # ============================================================
            logger.info("\n" + "="*80)
            logger.info("ORCHESTRATOR: Learning Cycle Complete")
            logger.info("="*80)

            cycle_report = {
                'target': target,
                'timestamp': datetime.now().isoformat(),
                'status': 'COMPLETED',
                
                # Results
                'drift': drift_result,
                'risk': risk_result,
                'tests_executed': test_results.get('tests_executed', 0),
                'findings': {
                    'critical': test_results.get('critical_issues', 0),
                    'high': test_results.get('high_issues', 0),
                    'medium': test_results.get('medium_issues', 0),
                    'total': len(test_results.get('findings', []))
                },
                
                # Test provider info
                'test_providers_used': test_results.get('providers_used', []),
                
                # Learning outcomes
                'learning_triggered': learning_triggered,
                'risk_adjusted': adjusted_risk != initial_risk,
                'feedback_quality': self._calculate_cycle_quality(
                    drift_result, risk_result, test_results
                )
            }
            
            # Store cycle results
            self._store_cycle_results(cycle_report)
            
            return cycle_report

        except Exception as e:
            logger.error(f"Orchestration error: {str(e)}", exc_info=True)
            return {
                'status': 'FAILED',
                'error': str(e),
                'target': target,
                'timestamp': datetime.now().isoformat()
            }

    def _execute_dynamic_tests(self, target, risk_result, drift_result, env_data, threat_data):
        """
        Execute tests using dynamic test orchestrator with free online tools
        
        Automatically selects and runs appropriate providers based on:
        - Risk score
        - Drift detection
        - Environment characteristics
        - Available providers
        """
        try:
            logger.info("Executing dynamic tests with free online tools...")
            
            # Execute tests with dynamic orchestrator
            results = self.dynamic_test_orchestrator.execute_tests(
                target=target,
                risk_score=risk_result.get('risk_score', 0.5),
                drift_score=drift_result.get('overall_drift', 0.0),
                config={
                    'max_duration': 10,  # minutes per provider
                    'environment': env_data,
                    'threats': threat_data
                }
            )
            
            # Transform results to match expected format
            transformed_results = {
                'timestamp': results['timestamp'],
                'target': target,
                'status': 'COMPLETED',
                'tests_executed': len(results.get('providers_used', [])),
                'providers_used': results.get('providers_used', []),
                'findings': results.get('findings', []),
                'test_results': results.get('findings', []),  # Alias for compatibility
                'execution_summary': results.get('execution_summary', {}),
                'critical_issues': 0,
                'high_issues': 0,
                'medium_issues': 0,
                'low_issues': 0,
                'false_positives': 0
            }
            
            # Count findings by severity
            for finding in results.get('findings', []):
                severity = finding.get('severity', 'Low')
                if severity == 'Critical':
                    transformed_results['critical_issues'] += 1
                elif severity == 'High':
                    transformed_results['high_issues'] += 1
                elif severity == 'Medium':
                    transformed_results['medium_issues'] += 1
                elif severity == 'Low':
                    transformed_results['low_issues'] += 1
            
            logger.info(f" Dynamic tests completed:")
            logger.info(f"  Providers: {', '.join(results.get('providers_used', []))}")
            logger.info(f"  Findings: {transformed_results['critical_issues']} critical, "
                       f"{transformed_results['high_issues']} high, "
                       f"{transformed_results['medium_issues']} medium")
            
            return transformed_results
            
        except Exception as e:
            logger.error(f"Dynamic test execution failed: {str(e)}", exc_info=True)
            
            # Return empty results on failure
            return {
                'timestamp': datetime.now().isoformat(),
                'target': target,
                'status': 'FAILED',
                'error': str(e),
                'tests_executed': 0,
                'providers_used': [],
                'findings': [],
                'test_results': [],
                'critical_issues': 0,
                'high_issues': 0,
                'medium_issues': 0,
                'low_issues': 0,
                'false_positives': 0
            }

    def _extract_application_risk_features(self, target, env_data, threat_data):
        """
        Extract application-based features for risk prediction
        NOT CVE-based features
        """
        features = {}
        
        # === PORT & SERVICE EXPOSURE ===
        open_ports = env_data.get('open_ports', [])
        dangerous_ports = [21, 23, 3389, 1433, 3306, 5432, 6379, 27017]
        
        features['port_exposure_score'] = len(open_ports) / 20.0
        features['has_dangerous_ports'] = 1.0 if any(p in dangerous_ports for p in open_ports) else 0.0
        features['service_count'] = len(env_data.get('services', [])) / 10.0
        
        # === SERVER TECHNOLOGY RISK ===
        server = env_data.get('web_server', '').lower()
        outdated_indicators = ['apache/2.2', 'apache/2.3', 'nginx/1.10', 'iis/7', 'iis/8.0']
        features['outdated_server'] = 1.0 if any(ind in server for ind in outdated_indicators) else 0.0
        
        # === SECURITY CONFIGURATION ===
        security_headers = env_data.get('security_headers', {})
        critical_headers = ['Strict-Transport-Security', 'Content-Security-Policy', 
                          'X-Frame-Options', 'X-Content-Type-Options']
        missing_count = sum(1 for h in critical_headers 
                          if security_headers.get(h) == 'Not Set')
        features['missing_security_headers'] = missing_count / len(critical_headers)
        
        features['ssl_error'] = 1.0 if env_data.get('ssl_error') else 0.0
        
        # === THREAT LANDSCAPE ===
        trending_attacks = threat_data.get('trending_attacks', [])
        cisa_exploits = [a for a in trending_attacks if a.get('source') == 'CISA_KEV']
        features['active_exploits_count'] = len(cisa_exploits) / 10.0
        
        features['critical_cves'] = min(threat_data.get('critical_cves', 0) / 5.0, 1.0)
        features['avg_cvss'] = threat_data.get('avg_cvss', 0.0) / 10.0
        
        # === TECHNOLOGY VULNERABILITIES ===
        frameworks = env_data.get('frameworks', [])
        cves = threat_data.get('cves', [])
        vuln_tech_count = sum(1 for fw in frameworks 
                             if any(fw.lower() in cve.get('description', '').lower() 
                                  for cve in cves))
        features['vulnerable_tech_count'] = min(vuln_tech_count / 3.0, 1.0)
        
        # === EXPOSURE INDICATORS ===
        directories = env_data.get('directory_enumeration', {})
        features['exposed_sensitive_paths'] = 1.0 if len(directories.get('interesting_findings', [])) > 0 else 0.0
        
        disclosure_headers = ['Server', 'X-Powered-By', 'X-AspNet-Version']
        headers = env_data.get('security_headers', {})
        disclosed_count = sum(1 for h in disclosure_headers if h in headers)
        features['info_disclosure'] = disclosed_count / len(disclosure_headers)
        
        # === PROTECTION MECHANISMS ===
        waf_detected = env_data.get('waf_detected', [])
        features['lacks_waf'] = 0.0 if len(waf_detected) > 0 else 1.0
        
        return features

    def update_risk_with_findings(self, initial_risk, test_results):
        """
        Adjust risk score based on actual test findings
        Closes the feedback loop
        """
        # Handle both 'findings' and 'test_results' keys
        findings = test_results.get('findings', test_results.get('test_results', []))
        
        # Count by severity
        critical_count = sum(1 for f in findings if f.get('severity') == 'Critical')
        high_count = sum(1 for f in findings if f.get('severity') == 'High')
        medium_count = sum(1 for f in findings if f.get('severity') == 'Medium')
        low_count = sum(1 for f in findings if f.get('severity') == 'Low')
        
        # Calculate findings-based risk
        if critical_count > 0:
            findings_risk = 0.90 + min(critical_count * 0.02, 0.08)
        elif high_count >= 2:
            findings_risk = 0.75 + min(high_count * 0.03, 0.15)
        elif high_count == 1:
            findings_risk = 0.65
        elif medium_count >= 3:
            findings_risk = 0.50
        elif medium_count > 0:
            findings_risk = 0.35
        else:
            findings_risk = initial_risk
        
        # Weighted combination: 30% initial, 70% findings
        adjusted_risk = 0.30 * initial_risk + 0.70 * findings_risk
        
        logger.info(f"Risk adjustment details:")
        logger.info(f"  Initial prediction: {initial_risk:.3f}")
        logger.info(f"  Findings-based risk: {findings_risk:.3f}")
        logger.info(f"  Weighted combination: {adjusted_risk:.3f}")
        logger.info(f"  Findings breakdown: {critical_count} critical, {high_count} high, "
                   f"{medium_count} medium, {low_count} low")
        
        return min(1.0, adjusted_risk)

    def _run_continuous_learning_cycle(self, target, env_data, threat_data, 
                                      drift_result, risk_result, test_results):
        """
        Continuous learning with multi-source feedback fusion
        """
        try:
            logger.info("\n" + "-"*80)
            logger.info("CONTINUOUS LEARNING CYCLE")
            logger.info("-"*80)
            
            # Structure feedback data
            feedback_data = self._structure_feedback_data(
                target, env_data, threat_data, drift_result, risk_result, test_results
            )
            
            # Calculate outcome quality
            predicted_risk = risk_result.get('risk_level')
            actual_severity = self._calculate_actual_severity(test_results)
            
            outcome_quality = self._calculate_comprehensive_outcome_quality(
                feedback_data, predicted_risk, actual_severity
            )
            
            logger.info(f"\nFeedback Analysis:")
            logger.info(f"  Predicted Risk: {predicted_risk}")
            logger.info(f"  Actual Severity: {actual_severity}")
            logger.info(f"  Outcome Quality: {outcome_quality:.3f}")
            
            # Update adaptive weights
            logger.info("\nUpdating feedback source weights...")
            self.system.adaptive_weighting.update_weights([feedback_data], outcome_quality)
            
            current_weights = self.system.adaptive_weighting.get_current_weights()
            logger.info("Current feedback weights:")
            for source, weight in current_weights.items():
                logger.info(f"  {source}: {weight:.4f}")
            
            # Store feedback in history
            self.feedback_history.append({
                'timestamp': datetime.now().isoformat(),
                'target': target,
                'outcome_quality': outcome_quality,
                'predicted_risk': predicted_risk,
                'actual_severity': actual_severity,
                'drift_score': drift_result.get('overall_drift', 0.0)
            })
            
            if len(self.feedback_history) > 100:
                self.feedback_history.pop(0)
            
            # Retraining decision
            should_retrain = self._should_retrain(
                drift_result, 
                predicted_risk, 
                actual_severity, 
                test_results,
                outcome_quality
            )
            
            if should_retrain:
                logger.warning("\n RETRAINING TRIGGERED")
                logger.info("Executing learning pipeline...")
                
                pipeline_result = self.system.learning_pipeline.execute_pipeline(force=False)
                
                logger.info(f"Pipeline execution: {pipeline_result.get('status', 'UNKNOWN')}")
                return True
            else:
                logger.info("\n Models stable - no retraining needed")
                return False
                
        except Exception as e:
            logger.error(f"Continuous learning cycle error: {str(e)}", exc_info=True)
            return False

    def _structure_feedback_data(self, target, env_data, threat_data, 
                                 drift_result, risk_result, test_results):
        """Structure feedback data for adaptive learning"""
        return {
            'test_results': {
                'timestamp': test_results.get('timestamp', datetime.now().isoformat()),
                'target': target,
                'status': test_results.get('status', 'COMPLETED'),
                'tests_executed': test_results.get('tests_executed', 0),
                'findings': test_results.get('findings', test_results.get('test_results', [])),
                'critical_count': test_results.get('critical_issues', 0),
                'high_count': test_results.get('high_issues', 0),
                'false_positives': test_results.get('false_positives', 0)
            },
            'threat_intel': {
                'target': target,
                'timestamp': threat_data.get('timestamp', datetime.now().isoformat()),
                'cves': threat_data.get('cves', []),
                'critical_cves': threat_data.get('critical_cves', 0),
                'high_cves': threat_data.get('high_cves', 0),
                'trending_attacks': threat_data.get('trending_attacks', []),
                'avg_cvss': threat_data.get('avg_cvss', 0.0)
            },
            'remediation': self.system.remediation_tracker.get_remediation_feedback(),
            'environment': {
                'target': target,
                'timestamp': env_data.get('timestamp', datetime.now().isoformat()),
                'scan_successful': env_data.get('scan_successful', False),
                'open_ports': env_data.get('open_ports', []),
                'services': env_data.get('services', []),
                'security_headers': env_data.get('security_headers', {}),
                'frameworks': env_data.get('frameworks', [])
            },
            'drift_analysis': drift_result,
            'risk_prediction': risk_result,
            'timestamp': datetime.now().isoformat()
        }

    def _calculate_comprehensive_outcome_quality(self, feedback_data, 
                                                 predicted_risk, actual_severity):
        """Calculate comprehensive outcome quality"""
        quality_components = []
        
        # 1. Prediction accuracy (30%)
        prediction_match = {
            ('Low', 'LOW'): 1.0, ('Medium', 'MEDIUM'): 1.0,
            ('High', 'HIGH'): 1.0, ('Critical', 'CRITICAL'): 1.0
        }
        prediction_quality = prediction_match.get((predicted_risk, actual_severity), 0.5)
        quality_components.append(('prediction', prediction_quality, 0.30))
        
        # 2. Test results quality (25%)
        test_results = feedback_data.get('test_results', {})
        findings = test_results.get('findings', [])
        total_findings = len(findings)
        false_positives = test_results.get('false_positives', 0)
        
        test_quality = 1.0 - (false_positives / total_findings) if total_findings > 0 else 0.8
        quality_components.append(('test_results', test_quality, 0.25))
        
        # 3. Threat intelligence relevance (20%)
        threat_intel = feedback_data.get('threat_intel', {})
        critical_cves = threat_intel.get('critical_cves', 0)
        high_cves = threat_intel.get('high_cves', 0)
        threat_quality = min(1.0, (critical_cves + high_cves) / 10.0)
        quality_components.append(('threat_intel', threat_quality, 0.20))
        
        # 4. Remediation effectiveness (15%)
        remediation = feedback_data.get('remediation', {})
        remediation_quality = remediation.get('effectiveness', 0.5)
        quality_components.append(('remediation', remediation_quality, 0.15))
        
        # 5. Environment stability (10%)
        drift = feedback_data.get('drift_analysis', {})
        drift_score = drift.get('overall_drift', 0.0)
        env_quality = 1.0 - min(drift_score, 1.0)
        quality_components.append(('environment', env_quality, 0.10))
        
        total_quality = sum(quality * weight for _, quality, weight in quality_components)
        
        logger.info("\n  Outcome Quality Breakdown:")
        for name, quality, weight in quality_components:
            logger.info(f"    {name:15s}: {quality:.3f} (weight: {weight:.2f})")
        
        return total_quality

    def _calculate_actual_severity(self, test_results):
        """Calculate actual severity from test findings"""
        critical_found = test_results.get('critical_issues', 0)
        high_found = test_results.get('high_issues', 0)
        medium_found = test_results.get('medium_issues', 0)

        if critical_found > 0:
            return 'CRITICAL'
        elif high_found > 0:
            return 'HIGH'
        elif medium_found > 0:
            return 'MEDIUM'
        else:
            return 'LOW'

    def _should_retrain(self, drift_result, predicted_risk, actual_severity, 
                       test_results, outcome_quality):
        """Comprehensive retraining decision logic"""
        drift_score = drift_result.get('overall_drift', 0)
        drift_high = drift_score > 0.4
        
        # Prediction error
        prediction_wrong = (predicted_risk.lower() != actual_severity.lower())
        prediction_significantly_wrong = False
        
        severity_map = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
        if prediction_wrong:
            pred_level = severity_map.get(predicted_risk.lower(), 2)
            actual_level = severity_map.get(actual_severity.lower(), 2)
            prediction_significantly_wrong = abs(pred_level - actual_level) >= 2
        
        # Performance issues
        findings = test_results.get('findings', test_results.get('test_results', []))
        false_positives = test_results.get('false_positives', 0)
        high_fp_rate = (false_positives / max(len(findings), 1)) > 0.3
        
        # Quality check
        low_quality = outcome_quality < 0.6
        
        # Check feedback history
        consistent_errors = False
        if len(self.feedback_history) >= 5:
            recent_qualities = [f['outcome_quality'] for f in self.feedback_history[-5:]]
            consistent_errors = np.mean(recent_qualities) < 0.65
        
        # Retraining decision
        reasons = []
        if drift_high:
            reasons.append(f"High drift ({drift_score:.3f})")
        if prediction_significantly_wrong:
            reasons.append(f"Significant prediction error ({predicted_risk} vs {actual_severity})")
        if low_quality:
            reasons.append(f"Low outcome quality ({outcome_quality:.3f})")
        if high_fp_rate:
            reasons.append(f"High false positive rate ({false_positives}/{len(findings)})")
        if consistent_errors:
            reasons.append("Consistent quality issues")
        
        should_retrain = len(reasons) > 0
        
        logger.info(f"\n Retraining Decision Analysis:")
        logger.info(f"  Drift: {drift_score:.3f} (threshold: 0.4)")
        logger.info(f"  Prediction error: {prediction_wrong} (significant: {prediction_significantly_wrong})")
        logger.info(f"  Outcome quality: {outcome_quality:.3f} (threshold: 0.6)")
        logger.info(f"  False positive rate: {false_positives}/{len(findings)}")
        logger.info(f"  Consistent errors: {consistent_errors}")
        logger.info(f"  Decision: {' RETRAIN' if should_retrain else ' SKIP'}")
        
        if should_retrain:
            logger.info(f"  Reasons: {'; '.join(reasons)}")
        
        return should_retrain

    # def _trigger_emergency_learning(self):
    #     """Trigger immediate learning when critical drift detected"""
    #     logger.warning(" EMERGENCY LEARNING TRIGGERED (High Drift)")
    #     try:
    #         self.system.learning_pipeline.execute_pipeline(force=True)
    #         logger.info(" Emergency learning completed")
    #     except Exception as e:
    #         logger.error(f"Emergency learning failed: {str(e)}", exc_info=True)

    def _calculate_cycle_quality(self, drift_result, risk_result, test_results):
        """Calculate overall cycle execution quality"""
        components = []
        
        # Drift detection quality
        drift_quality = 1.0 - min(drift_result.get('overall_drift', 0), 1.0)
        components.append(drift_quality * 0.3)
        
        # Risk assessment quality (confidence)
        risk_confidence = risk_result.get('confidence', 'medium')
        confidence_map = {'low': 0.5, 'medium': 0.7, 'high': 0.9}
        components.append(confidence_map.get(risk_confidence, 0.7) * 0.3)
        
        # Test execution quality
        tests_executed = test_results.get('tests_executed', 0)
        test_quality = min(tests_executed / 10.0, 1.0)
        components.append(test_quality * 0.4)
        
        return sum(components)

    def _store_cycle_results(self, cycle_report):
        """Store cycle execution results in database"""
        try:
            import json
            
            query = """
                INSERT INTO system_cycles 
                (timestamp, target, status, drift_score, risk_score, 
                 tests_executed, findings, learning_triggered, feedback_quality)
                VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
            """
            
            params = (
                cycle_report['timestamp'],
                cycle_report['target'],
                cycle_report['status'],
                cycle_report['drift']['overall_drift'],
                cycle_report['risk']['risk_score'],
                cycle_report['tests_executed'],
                json.dumps(cycle_report['findings']),
                cycle_report['learning_triggered'],
                cycle_report['feedback_quality']
            )
            
            # Create table if not exists
            self.db.connection.cursor().execute("""
                CREATE TABLE IF NOT EXISTS system_cycles (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP,
                    target VARCHAR(255),
                    status VARCHAR(50),
                    drift_score FLOAT,
                    risk_score FLOAT,
                    tests_executed INT,
                    findings JSONB,
                    learning_triggered BOOLEAN,
                    feedback_quality FLOAT
                )
            """)
            
            self.db.execute_query(query, params)
            logger.debug(" Cycle results stored in database")
            
        except Exception as e:
            logger.error(f"Failed to store cycle results: {str(e)}")

    def get_system_state(self):
        """Get current system state for monitoring"""
        return {
            'timestamp': datetime.now().isoformat(),
            'drift': self.state.get('last_drift', {}),
            'risk': self.state.get('last_risk_prediction', {}),
            'learning_active': self.state.get('learning_triggered', False),
            'feedback_history_size': len(self.feedback_history),
            'current_weights': self.system.adaptive_weighting.get_current_weights()
        }

    def get_learning_stats(self):
        """Get continuous learning statistics"""
        if not self.feedback_history:
            return {
                'total_cycles': 0,
                'avg_outcome_quality': 0.0,
                'retraining_count': 0
            }
        
        return {
            'total_cycles': len(self.feedback_history),
            'avg_outcome_quality': np.mean([f['outcome_quality'] for f in self.feedback_history]),
            'avg_drift': np.mean([f['drift_score'] for f in self.feedback_history]),
            'retraining_count': sum(1 for f in self.feedback_history 
                                   if f.get('retraining_triggered', False)),
            'prediction_accuracy': sum(1 for f in self.feedback_history 
                                      if f['predicted_risk'].lower() == f['actual_severity'].lower()) / len(self.feedback_history)
        }    
    
    def _load_historical_drift_samples(self, target, limit=4):
        """
        Load previous drift samples for this specific target from database
        Returns list of drift_state dictionaries
        """
        try:
            # Try to load from drift_history table
            query = """
                SELECT timestamp, metrics
                FROM drift_history
                WHERE target = %s
                ORDER BY timestamp DESC
                LIMIT %s
            """
            
            results = self.db.execute_query(query, (target, limit))
            
            if not results or len(results) == 0:
                logger.debug(f"No drift_history records found for {target}")
                # Fallback: try to load from system_cycles
                return self._load_drift_samples_from_cycles(target, limit)
            
            import json
            historical_samples = []
            
            for row in results:
                try:
                    timestamp, metrics_json = row
                    
                    # Parse stored metrics
                    if isinstance(metrics_json, str):
                        metrics = json.loads(metrics_json)
                    elif isinstance(metrics_json, dict):
                        metrics = metrics_json
                    else:
                        logger.warning(f"Unexpected metrics type: {type(metrics_json)}")
                        continue
                    
                    # Reconstruct drift_state from stored metrics
                    vuln_metrics = metrics.get('vulnerability_metrics', {})
                    env_metrics = metrics.get('environment_metrics', {})
                    
                    drift_state = {
                        'critical_count': vuln_metrics.get('critical', 0),
                        'high_count': vuln_metrics.get('high', 0),
                        'medium_count': vuln_metrics.get('medium', 0),
                        'recent_cves': vuln_metrics.get('cves_total', 0),
                        'avg_cvss_score': vuln_metrics.get('avg_cvss', 0),
                        'services': [],
                        'open_ports': [],
                        'frameworks': [],
                        'has_remote_ports': env_metrics.get('open_ports_count', 0) > 0,
                        'missing_security_headers': env_metrics.get('missing_headers_count', 0),
                        'waf_detected': env_metrics.get('waf_present', 0) > 0.5,
                        'ssl_error': False
                    }
                    
                    historical_samples.append(drift_state)
                    
                except Exception as e:
                    logger.warning(f"Failed to parse historical sample: {str(e)}")
                    continue
            
            if historical_samples:
                logger.info(f" Loaded {len(historical_samples)} drift samples for {target}")
            
            return historical_samples
                
        except Exception as e:
            logger.error(f"Failed to load historical drift samples: {str(e)}")
            return []

    def _load_drift_samples_from_cycles(self, target, limit=4):
        """
        Fallback: Load drift samples from system_cycles table
        """
        try:
            query = """
                SELECT timestamp, drift_score, findings
                FROM system_cycles
                WHERE target = %s AND status = 'COMPLETED'
                ORDER BY timestamp DESC
                LIMIT %s
            """
            
            results = self.db.execute_query(query, (target, limit))
            
            if not results:
                logger.debug(f"No system_cycles records found for {target}")
                return []
            
            import json
            historical_samples = []
            
            for row in results:
                try:
                    timestamp, drift_score, findings_json = row
                    
                    # Parse findings
                    if isinstance(findings_json, str):
                        findings = json.loads(findings_json)
                    elif isinstance(findings_json, dict):
                        findings = findings_json
                    else:
                        findings = {}
                    
                    # Create approximate drift_state from findings
                    drift_state = {
                        'critical_count': findings.get('critical', 0),
                        'high_count': findings.get('high', 0),
                        'medium_count': findings.get('medium', 0),
                        'recent_cves': findings.get('total', 0),
                        'avg_cvss_score': 0,
                        'services': [],
                        'open_ports': [],
                        'frameworks': [],
                        'has_remote_ports': True,
                        'missing_security_headers': 0,
                        'waf_detected': [],
                        'ssl_error': False
                    }
                    
                    historical_samples.append(drift_state)
                    
                except Exception as e:
                    logger.warning(f"Failed to parse cycle record: {str(e)}")
                    continue
            
            if historical_samples:
                logger.info(f" Loaded {len(historical_samples)} samples from cycles for {target}")
            
            return historical_samples
                
        except Exception as e:
            logger.error(f"Failed to load from system_cycles: {str(e)}")
            return []

    def _trigger_emergency_learning(self):
        """Trigger immediate learning when critical drift detected"""
        logger.warning(" EMERGENCY LEARNING TRIGGERED (High Drift)")
        try:
            self.system.learning_pipeline.execute_pipeline(force=True)
            logger.info(" Emergency learning completed")
        except Exception as e:
            logger.error(f"Emergency learning failed: {str(e)}", exc_info=True)
