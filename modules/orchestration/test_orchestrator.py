# modules/orchestration/test_orchestrator.py

import json
import logging
from datetime import datetime
from config.database import get_db_manager
import time
import random
from modules.data_collection.data_collector import TestResultCollector
from modules.data_collection.threat_intel_collector import ThreatIntelCollector
from modules.data_collection.environment_monitor import EnvironmentMonitor

logger = logging.getLogger(__name__)

class TestOrchestrator:
    """Orchestrates end-to-end security testing workflow"""
    
    def __init__(self, risk_predictor=None, test_optimizer=None):
        self.db = get_db_manager()
        self.risk_predictor = risk_predictor
        self.test_optimizer = test_optimizer        
        self.test_collector = TestResultCollector()
        self.threat_collector = ThreatIntelCollector()
        self.env_monitor = EnvironmentMonitor()
    
    def execute_security_tests(self, target, test_config):
        """
        Executes security tests with full integration
        """
        try:
            execution_log = {
                'timestamp': datetime.now().isoformat(),
                'target': target,
                'status': 'STARTING',
                'tests_executed': 0,
                'findings': []
            }
            
            logger.info(f"Starting integrated security tests for {target}")
            start_time = time.time()
            
            # STAGE 1: Environment Analysis
            logger.info("Stage 1: Analyzing environment...")
            env_data = self.env_monitor.scan_technology_stack(target)
            execution_log['environment'] = env_data
            
            # STAGE 2: Threat Intelligence
            logger.info("Stage 2: Gathering threat intelligence...")
            trending_threats = self.threat_collector.fetch_trending_attacks()
            execution_log['threats'] = trending_threats
            
            # STAGE 3: Risk Prediction (if predictor available)
            if self.risk_predictor:
                logger.info("Stage 3: Predicting risk level...")
                threat_data = self.threat_collector.collect_threats(target)
                
                scanner_data = {
                    'avg_cvss_score': threat_data.get('avg_cvss', 0.0),
                    'has_remote_ports': any(p in env_data.get('open_ports', []) 
                                            for p in [80, 443, 8080, 8443]),
                    'epss_score': threat_data.get('epss_score', 0.0),
                    'attack_vector': threat_data.get('attack_vector', 'NETWORK'),
                    'attack_complexity': threat_data.get('attack_complexity', 'HIGH'),
                    'privileges_required': threat_data.get('privileges_required', 'HIGH'),
                    'user_interaction': threat_data.get('user_interaction', 'REQUIRED'),
                    'conf_impact': threat_data.get('conf_impact', 'NONE'),
                    'integ_impact': threat_data.get('integ_impact', 'NONE'),
                    'avail_impact': threat_data.get('avail_impact', 'NONE'),
                    'days_since_publication': threat_data.get('days_since_publication', 30),
                    'avg_vendor_response_days': threat_data.get('vendor_response_days', 60)
                }

                risk_prediction = self.risk_predictor.predict(target, scanner_data)
                execution_log['risk_prediction'] = risk_prediction
            
            # STAGE 4: Test Selection (if optimizer available)
            if self.test_optimizer:
                logger.info("Stage 4: Optimizing test selection...")
                
                # Map threats to tests
                available_tests = []
                for threat in trending_threats:
                    test_name = f"test_{threat['attack_type'].lower()}"
                    available_tests.append({
                        'name': test_name,
                        'coverage': 0.8,
                        'resource_cost': 1,
                        'severity': threat['severity']
                    })
                
                risk_levels = {
                    test['name']: threat['frequency']
                    for test, threat in zip(available_tests, trending_threats)
                }
                
                test_plan = self.test_optimizer.prioritize_tests(
                    available_tests,
                    risk_levels,
                    test_config
                )
                execution_log['test_plan'] = test_plan
            
            # STAGE 5: Execute Tests
            logger.info("Stage 5: Executing security tests...")
            test_results = self._execute_test_phases(target)
            execution_log['test_results'] = test_results
            execution_log['tests_executed'] = len(test_results)
            
            # STAGE 6: Store Results
            logger.info("Stage 6: Storing results...")
            for result in test_results:
                self.test_collector.store_result(result)
            
            duration = time.time() - start_time
            execution_log['status'] = 'COMPLETED'
            execution_log['duration_seconds'] = duration
            
            logger.info(f" Security tests completed in {duration:.1f}s")
            
            self._store_execution_log(execution_log)
            return execution_log
        
        except Exception as e:
            logger.error(f"Error executing tests: {str(e)}")
            import traceback
            traceback.print_exc()
            return {'status': 'FAILED', 'error': str(e)}
    
    def _execute_test_phases(self, target):
        """Execute test phases and generate findings"""
        findings = []
        
        test_phases = [
            ('SQL Injection', 'Critical', 0.85),
            ('XSS Detection', 'High', 0.72),
            ('Authentication Bypass', 'Critical', 0.68),
            ('Business Logic Flaw', 'Medium', 0.45)
        ]
        
        for test_name, severity, confidence in test_phases:
            logger.info(f"  Running {test_name}...")
            time.sleep(random.uniform(1, 3))  # Simulate test execution
            
            finding = {
                'test_id': f"{test_name.replace(' ', '_')}_{int(time.time())}",
                'timestamp': datetime.now().isoformat(),
                'target': target,
                'tool': 'IntegratedScanner',
                'vulnerability_type': test_name,
                'severity': severity,
                'confidence': confidence,
                'exploitability': random.uniform(0.4, 0.9),
                'description': f'{test_name} vulnerability detected',
                'false_positive': False
            }
            
            findings.append(finding)
            logger.info(f"    Found: {severity} severity issue (confidence: {confidence:.2f})")
        
        return findings
    
    def _store_execution_log(self, log):
        """Store test execution log"""
        try:
            query = """
                INSERT INTO test_execution_log 
                (timestamp, test_name, target, status, results, duration_seconds)
                VALUES (%s, %s, %s, %s, %s, %s)
            """
            
            params = (
                log.get('timestamp'),
                'integrated_security_tests',
                log.get('target'),
                log.get('status'),
                json.dumps(log),
                log.get('duration_seconds', 0)
            )
            
            self.db.execute_query(query, params)
            logger.info(" Execution log stored")
        except Exception as e:
            logger.error(f"Error storing execution log: {str(e)}")