# main.py
"""
THREAT LEARNING SYSTEM - MAIN ENTRY POINT
Integrated with Generic Continuous Learning Framework (Paper 3)
"""

import logging
import sys
import argparse
from datetime import datetime
import time
import traceback
import atexit

from config.database import get_db_manager
from config.settings import API_CONFIG, DATABASE_CONFIG, LEARNING_CONFIG

# Data collection modules
from modules.data_collection.threat_intel_collector import ThreatIntelCollector
from modules.data_collection.environment_monitor import EnvironmentMonitor
from modules.data_collection.remediation_tracker import RemediationTracker
from modules.data_collection.real_scanner import RealNetworkScanner
from modules.data_collection.data_collector import TestResultCollector

# Fixed meta-learning modules
from modules.meta_learning.adaptive_feedback_weighting import AdaptiveFeedbackWeighting
from modules.meta_learning.context_aware_learner import ContextAwareLearner
from modules.meta_learning.drift_detection import DriftDetector

# Fixed task-learning modules
from modules.task_learning.risk_predictor import RiskPredictor
from modules.task_learning.test_selection_optimizer import DynamicTestOrchestrator

# Evaluation modules
from modules.evaluation.performance_monitor import PerformanceMonitor
from modules.evaluation.comprehensive_evaluator import ComprehensiveEvaluator

# Orchestration modules
from modules.orchestration.continuous_learning_pipeline import ContinuousLearningPipeline
from modules.orchestration.test_scheduler import TestScheduler
from modules.orchestration.test_orchestrator import TestOrchestrator
from modules.orchestration.system_orchestrator import SystemOrchestrator


def setup_logging(verbose=False):
    """Setup comprehensive logging"""
    import os
    os.makedirs('logs', exist_ok=True)

    level = logging.DEBUG if verbose else logging.INFO
    
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
        handlers=[
            logging.FileHandler(f'logs/threat_learning_{datetime.now().strftime("%Y%m%d_%H%M%S")}.log'),
            logging.StreamHandler()
        ]
    )
    return logging.getLogger(__name__)


logger = setup_logging()


class ThreatLearningSystem:
    """
    INTEGRATED THREAT LEARNING SYSTEM
    
    Features:
    - Generic continuous learning framework
    - Multi-source feedback fusion
    - Adaptive weight learning
    - Drift-aware retraining
    - Closed-loop feedback integration
    
    Paper 3 Compliance:
     Continuous Learning
     Feedback-Driven
     Self-Improving
     Closed-Loop
    """

    def __init__(self, config=None):
        """Initialize all system components with error handling"""
        try:
            logger.info("="*80)
            logger.info("Initializing Threat Learning System")
            logger.info("(Generic Continuous Learning Framework - Paper 3)")
            logger.info("="*80)

            self.config = config or {}
            
            # Database setup
            logger.info("\n[SETUP] Connecting to database...")
            self.db = get_db_manager()
            self.db.connect()
            self.db.initialize_schema()
            logger.info(" Database connected")

            # Data collection modules
            logger.info("\n[SETUP] Initializing data collection modules...")
            self.threat_collector = ThreatIntelCollector()
            self.environment_monitor = EnvironmentMonitor()
            self.remediation_tracker = RemediationTracker()
            self.real_scanner = RealNetworkScanner()
            self.test_collector = TestResultCollector()
            logger.info(" Data collection ready")

            # Meta-learning modules (FIXED)
            logger.info("\n[SETUP] Initializing meta-learning modules (with fixes)...")
            self.adaptive_weighting = AdaptiveFeedbackWeighting()
            self.context_learner = ContextAwareLearner()
            self.drift_detector = DriftDetector(window_size=20)
            logger.info(" Meta-learning ready")

            # Task-learning modules (FIXED)
            logger.info("\n[SETUP] Initializing task-learning modules (with fixes)...")
            self.risk_predictor = RiskPredictor()
            self.test_optimizer = DynamicTestOrchestrator()
            logger.info(" Task-learning ready")

            # Evaluation modules
            logger.info("\n[SETUP] Initializing evaluation modules...")
            self.performance_monitor = PerformanceMonitor()
            self.evaluator = ComprehensiveEvaluator()
            logger.info(" Evaluation ready")

            # Orchestration modules
            logger.info("\n[SETUP] Initializing orchestration modules...")
            self.test_orchestrator = TestOrchestrator(
                risk_predictor=self.risk_predictor,
                test_optimizer=self.test_optimizer
            )
            self.learning_pipeline = ContinuousLearningPipeline(self)
            self.test_scheduler = TestScheduler()
            
            # INTEGRATED: System orchestrator with continuous learning
            self.system_orchestrator = SystemOrchestrator(self)
            logger.info(" Orchestration ready (with continuous learning)")

            # Initialize extended database schema
            logger.info("\n[SETUP] Initializing extended database schema...")
            self._initialize_extended_schema()
            logger.info(" Database schema ready")

            self.is_initialized = True
            logger.info("\n System initialized successfully!")
            logger.info("="*80 + "\n")

        except Exception as e:
            logger.error(f"\n INITIALIZATION FAILED: {str(e)}")
            logger.error(traceback.format_exc())
            self.is_initialized = False
            raise

    def _initialize_extended_schema(self):
        """Initialize all required database tables"""
        try:
            cursor = self.db.connection.cursor()

            # Table for drift events
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS drift_events (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    overall_drift FLOAT,
                    vulnerability_drift FLOAT,
                    service_drift FLOAT,
                    threat_drift FLOAT,
                    environment_drift FLOAT,
                    severity VARCHAR(20),
                    drift_detected BOOLEAN
                )
            """)

            # Table for risk predictions
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_predictions (
                    id SERIAL PRIMARY KEY,
                    target VARCHAR(255),
                    risk_level VARCHAR(20),
                    risk_score FLOAT,
                    initial_risk_score FLOAT,
                    adjusted_risk_score FLOAT,
                    adjustment_reason TEXT,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
                )
            """)

            # Table for model performance
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS model_performance (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    model_name VARCHAR(255),
                    model_version VARCHAR(50),
                    accuracy FLOAT,
                    precision_score FLOAT,
                    recall FLOAT,
                    f1_score FLOAT,
                    auc_roc FLOAT
                )
            """)

            # Table for learning pipeline executions
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS pipeline_executions (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    execution_duration_seconds FLOAT,
                    models_updated JSONB,
                    performance_improved BOOLEAN,
                    drift_score FLOAT,
                    retraining_reason TEXT,
                    status VARCHAR(20)
                )
            """)
            
            # Table for system cycles (NEW)
            cursor.execute("""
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
            
            # Table for feedback samples (NEW)
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS feedback_samples (
                    id SERIAL PRIMARY KEY,
                    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                    source VARCHAR(50),
                    data JSONB,
                    weight FLOAT,
                    confidence FLOAT,
                    outcome_quality FLOAT
                )
            """)

            self.db.connection.commit()
            logger.debug(" Extended schema initialized")

        except Exception as e:
            logger.error(f"Schema initialization error: {str(e)}")
            self.db.connection.rollback()

    def run_complete_cycle(self, target, config=None):
        """
        Run complete learning cycle using integrated orchestrator
        
        This implements Paper 3's closed-loop feedback with:
        - Multi-source data collection
        - Application-based risk features
        - Drift detection with actual variance
        - Test results feedback integration
        - Adaptive weight learning
        - Automated retraining decisions
        """
        if not self.is_initialized:
            logger.error(" System not initialized")
            return None

        try:
            logger.info("\n" + "="*80)
            logger.info("RUNNING COMPLETE LEARNING CYCLE")
            logger.info(f"Target: {target}")
            logger.info("="*80 + "\n")

            start_time = time.time()
            
            # Use integrated orchestrator with continuous learning
            result = self.system_orchestrator.run_complete_cycle(target)
            
            execution_time = time.time() - start_time
            result['execution_time_seconds'] = round(execution_time, 2)
            
            # Log summary
            if result.get('status') == 'COMPLETED':
                logger.info("\n" + "="*80)
                logger.info(" CYCLE COMPLETED SUCCESSFULLY")
                logger.info("="*80)
                logger.info(f"Execution time: {execution_time:.2f}s")
                logger.info(f"Risk: {result['risk']['risk_level']} ({result['risk']['risk_score']:.3f})")
                logger.info(f"Drift: {result['drift']['severity']} ({result['drift']['overall_drift']:.3f})")
                logger.info(f"Tests: {result['tests_executed']}")
                logger.info(f"Findings: {result['findings']['critical']} critical, "
                          f"{result['findings']['high']} high")
                logger.info(f"Learning: {' Triggered' if result['learning_triggered'] else ' Skipped'}")
            
            return result

        except Exception as e:
            logger.error(f" Learning cycle failed: {str(e)}")
            logger.error(traceback.format_exc())
            return {
                'status': 'FAILED',
                'error': str(e),
                'target': target,
                'timestamp': datetime.now().isoformat()
            }

    def train_models(self, days_back=365, skip_training=False):
        """
        Train models with real-world data
        Uses temporal validation to prevent overfitting
        """
        if skip_training:
            logger.info("\n[TRAINING] Skipping training - using existing model")
            if not self.risk_predictor.is_trained:
                logger.warning(" No pre-trained model found - will use heuristic fallback")
            return True

        try:
            logger.info("\n" + "="*80)
            logger.info("TRAINING MODELS WITH REAL-WORLD DATA")
            logger.info("="*80 + "\n")

            # Train risk predictor with temporal validation
            success = self.risk_predictor.train_with_real_data(
                days_back=days_back,
                use_temporal_validation=True
            )

            if success:
                logger.info(" Risk predictor trained successfully")

                # Evaluate trained model
                logger.info("\n[EVALUATION] Evaluating trained model...")
                self._evaluate_trained_model()

                return True
            else:
                logger.warning(" Model training failed - will use heuristic")
                return False

        except Exception as e:
            logger.error(f" Training failed: {str(e)}")
            logger.error(traceback.format_exc())
            return False

    def _evaluate_trained_model(self):
        """Evaluate the trained model on test data"""
        try:
            # Fetch test data
            test_df = self.risk_predictor.fetch_real_vulnerability_data(
                days_back=90, limit=500
            )

            if len(test_df) < 100:
                logger.warning(" Insufficient test data for evaluation")
                return

            # Prepare test set
            X_test = test_df[self.risk_predictor.feature_names].values
            y_test = test_df['label'].values

            # Scale
            X_test_scaled = self.risk_predictor.scaler.transform(X_test)

            # Predict
            y_pred = self.risk_predictor.model.predict(X_test_scaled)
            y_pred_proba = self.risk_predictor.model.predict_proba(X_test_scaled)[:, 1]

            # Evaluate
            from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

            metrics = {
                'accuracy': accuracy_score(y_test, y_pred),
                'precision': precision_score(y_test, y_pred, zero_division=0),
                'recall': recall_score(y_test, y_pred, zero_division=0),
                'f1': f1_score(y_test, y_pred, zero_division=0),
                'auc_roc': roc_auc_score(y_test, y_pred_proba) if len(set(y_test)) > 1 else 0
            }

            logger.info("\n[EVALUATION] Model Performance on Test Data:")
            logger.info(f"  Accuracy:  {metrics['accuracy']:.4f}")
            logger.info(f"  Precision: {metrics['precision']:.4f}")
            logger.info(f"  Recall:    {metrics['recall']:.4f}")
            logger.info(f"  F1-Score:  {metrics['f1']:.4f}")
            logger.info(f"  AUC-ROC:   {metrics['auc_roc']:.4f}")

            # Store metrics
            self.risk_predictor._store_performance_metrics(metrics)

        except Exception as e:
            logger.error(f" Model evaluation failed: {str(e)}")

    def generate_system_report(self):
        """Generate comprehensive system status report"""
        
        # Get learning statistics
        learning_stats = self.system_orchestrator.get_learning_stats()
        system_state = self.system_orchestrator.get_system_state()
        
        report = f"""

{'='*80}
THREAT LEARNING SYSTEM - STATUS REPORT
{'='*80}

System Information:
  Status: {' ACTIVE' if self.is_initialized else ' INACTIVE'}
  Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}
  
Module Status:
   Data Collection
   Meta-Learning (Adaptive Feedback Weighting)
   Task-Learning (Risk Prediction, Test Optimization)
   Evaluation
   Orchestration (Continuous Learning)

Continuous Learning Status:
  Total Cycles: {learning_stats.get('total_cycles', 0)}
  Avg Outcome Quality: {learning_stats.get('avg_outcome_quality', 0):.3f}
  Avg Drift Score: {learning_stats.get('avg_drift', 0):.3f}
  Retraining Count: {learning_stats.get('retraining_count', 0)}
  Prediction Accuracy: {learning_stats.get('prediction_accuracy', 0):.1%}

Current Feedback Weights:
"""
        
        # Add current weights
        for source, weight in system_state.get('current_weights', {}).items():
            report += f"  {source:20s}: {weight:.4f}\n"
        
        report += f"""
Key Features:
   Application-based risk features (not CVE-based)
   Drift detection with actual variance
   Test results feedback integration
   Adaptive multi-source feedback fusion
   Automated retraining decisions
   Temporal validation (prevents overfitting)
   SMOTE for class imbalance
   Comprehensive logging and monitoring

Paper 3 Compliance:
   Continuous Learning
   Feedback-Driven
   Self-Improving
   Closed-Loop

{'='*80}
"""
        return report

    def shutdown(self):
        """Gracefully shutdown the system"""
        try:
            logger.info("\n" + "="*80)
            logger.info("Shutting down Threat Learning System...")
            logger.info("="*80)

            # Save threat intelligence enrichment cache
            if hasattr(self, 'threat_collector'):
                self.threat_collector.shutdown()

            # Disconnect database
            if hasattr(self, 'db') and self.db:
                self.db.disconnect()
                logger.info(" Database disconnected")

            logger.info(" System shutdown complete")
            logger.info("="*80 + "\n")

        except Exception as e:
            logger.error(f" Error during shutdown: {str(e)}")


def create_argument_parser():
    """Create command-line argument parser"""
    parser = argparse.ArgumentParser(
        description="Threat Learning System - Continuous Learning Security Assessment",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  %(prog)s http://example.com
  %(prog)s https://target.com --train-days 180
  %(prog)s http://192.168.1.100 --skip-training
  %(prog)s https://api.example.com --test-run --verbose
        """
    )

    parser.add_argument(
        'target',
        help='Target URL (http://host or https://host)'
    )

    parser.add_argument(
        '--train-days',
        type=int,
        default=365,
        help='Days of vulnerability data for training (default: 365)'
    )

    parser.add_argument(
        '--skip-training',
        action='store_true',
        help='Skip model training, use existing model'
    )

    parser.add_argument(
        '--test-run',
        action='store_true',
        help='Run in test mode with limited scope'
    )

    parser.add_argument(
        '--verbose',
        action='store_true',
        help='Enable verbose logging'
    )
    
    parser.add_argument(
        '--report',
        action='store_true',
        help='Show detailed system report after execution'
    )

    return parser


def validate_target(target):
    """Validate target URL format"""
    if not (target.startswith('http://') or target.startswith('https://')):
        logger.error(" Target must start with http:// or https://")
        return False
    return True


def main():
    """Main entry point"""
    try:
        # Parse arguments
        parser = create_argument_parser()
        args = parser.parse_args()

        # Setup logging with verbosity
        global logger
        logger = setup_logging(verbose=args.verbose)

        # Validate target
        if not validate_target(args.target):
            sys.exit(1)

        # Initialize system
        logger.info("="*80)
        logger.info("THREAT LEARNING SYSTEM")
        logger.info("Generic Continuous Learning Framework (Paper 3)")
        logger.info("="*80 + "\n")
        
        system = ThreatLearningSystem()

        # Print initial system report
        logger.info(system.generate_system_report())

        # Train models
        if not args.skip_training:
            system.train_models(
                days_back=args.train_days,
                skip_training=False
            )
        else:
            logger.info("\n[TRAINING] Using existing model (--skip-training)")

        # Run complete learning cycle
        logger.info("\n[EXECUTION] Starting complete learning cycle...")

        config = {
            'max_duration': 5 if args.test_run else 10,
            'max_concurrent_tests': 2 if args.test_run else 5,
            'test_intensity': 'low' if args.test_run else 'high'
        }

        results = system.run_complete_cycle(args.target, config)

        # Generate final report
        if results and results.get('status') != 'FAILED':
            logger.info("\n" + "="*80)
            logger.info("ASSESSMENT COMPLETE")
            logger.info("="*80)

            # Print key results
            drift = results.get('drift', {})
            risk = results.get('risk', {})
            findings = results.get('findings', {})
            
            logger.info(f"\n{'='*80}")
            logger.info("RESULTS SUMMARY")
            logger.info(f"{'='*80}")
            logger.info(f"Target: {args.target}")
            logger.info(f"Execution Time: {results.get('execution_time_seconds', 0):.2f}s")
            logger.info(f"\nRisk Assessment:")
            logger.info(f"  Level: {risk.get('risk_level', 'UNKNOWN')}")
            logger.info(f"  Score: {risk.get('risk_score', 0):.4f}")
            if risk.get('initial_risk_score') != risk.get('adjusted_risk_score'):
                logger.info(f"  Adjustment: {risk.get('initial_risk_score', 0):.4f} to "
                          f"{risk.get('adjusted_risk_score', 0):.4f}")
            
            logger.info(f"\nDrift Analysis:")
            logger.info(f"  Severity: {drift.get('severity', 'UNKNOWN')}")
            logger.info(f"  Score: {drift.get('overall_drift', 0):.4f}")
            
            logger.info(f"\nSecurity Findings:")
            logger.info(f"  Critical: {findings.get('critical', 0)}")
            logger.info(f"  High: {findings.get('high', 0)}")
            logger.info(f"  Medium: {findings.get('medium', 0)}")
            logger.info(f"  Total: {findings.get('total', 0)}")
            
            logger.info(f"\nContinuous Learning:")
            logger.info(f"  Triggered: {'YES ' if results.get('learning_triggered') else 'NO '}")
            logger.info(f"  Feedback Quality: {results.get('feedback_quality', 0):.3f}")
            
            logger.info(f"{'='*80}\n")
            
        else:
            logger.error("\n Assessment failed")
            if results:
                logger.error(f"Error: {results.get('error', 'Unknown error')}")

        # Print detailed system report if requested
        if args.report:
            logger.info(system.generate_system_report())

        # Shutdown
        system.shutdown()
        
        # Exit with appropriate code
        sys.exit(0 if results and results.get('status') == 'COMPLETED' else 1)

    except KeyboardInterrupt:
        logger.info("\n System interrupted by user")
        sys.exit(0)
    except Exception as e:
        logger.error(f"\n Fatal error: {str(e)}")
        logger.error(traceback.format_exc())
        sys.exit(1)


if __name__ == "__main__":
    main()