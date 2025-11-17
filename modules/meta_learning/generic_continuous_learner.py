# modules/meta_learning/generic_continuous_learner.py
"""
GENERIC CONTINUOUS LEARNING FRAMEWORK
Paper 3 Implementation - Model Agnostic

Provides adaptive feedback fusion without exposing:
- Specific model architectures
- Integration matching logic
- Internal prediction mechanisms
"""

import logging
import numpy as np
from datetime import datetime
from abc import ABC, abstractmethod
from typing import Dict, List, Any, Optional

logger = logging.getLogger(__name__)


class FeedbackSource(ABC):
    """
    Abstract base class for feedback sources
    Allows any domain-specific feedback without hardcoding
    """
    
    @abstractmethod
    def collect_feedback(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Collect feedback from this source
        
        Args:
            context: Current system context (target, timestamp, etc.)
        
        Returns:
            Structured feedback dictionary
        """
        pass
    
    @abstractmethod
    def calculate_quality(self, feedback: Dict[str, Any]) -> float:
        """
        Calculate quality score for this feedback
        
        Returns:
            Quality score (0.0 to 1.0)
        """
        pass


class GenericContinuousLearner:
    """
    GENERIC continuous learning orchestrator
    
    Key Features (Paper 3):
    1. Multi-source feedback aggregation
    2. Adaptive weight learning
    3. Drift-aware retraining triggers
    4. Closed-loop refinement
    
    NO hardcoded models or integrations
    """
    
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.feedback_sources: Dict[str, FeedbackSource] = {}
        self.source_weights = {}
        self.feedback_history = []
        
        # Learning parameters
        self.min_feedback_samples = config.get('min_samples', 10)
        self.drift_threshold = config.get('drift_threshold', 0.3)
        self.weight_learning_rate = config.get('learning_rate', 0.1)
        
        logger.info("Initialized Generic Continuous Learner")
    
    def register_feedback_source(self, name: str, source: FeedbackSource, initial_weight: float = 0.25):
        """
        Register a new feedback source
        
        Args:
            name: Source identifier
            source: FeedbackSource implementation
            initial_weight: Starting weight (will be learned)
        """
        self.feedback_sources[name] = source
        self.source_weights[name] = initial_weight
        logger.info(f"Registered feedback source: {name} (weight: {initial_weight:.2f})")
    
    def collect_all_feedback(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Collect feedback from ALL registered sources
        
        Args:
            context: Current system context
        
        Returns:
            Aggregated feedback from all sources
        """
        feedback_collection = {
            'timestamp': datetime.now().isoformat(),
            'context': context,
            'sources': {}
        }
        
        for source_name, source in self.feedback_sources.items():
            try:
                feedback = source.collect_feedback(context)
                quality = source.calculate_quality(feedback)
                
                feedback_collection['sources'][source_name] = {
                    'data': feedback,
                    'quality': quality,
                    'weight': self.source_weights[source_name]
                }
                
                logger.debug(f"Collected {source_name}: quality={quality:.3f}")
            
            except Exception as e:
                logger.error(f"Failed to collect {source_name}: {e}", exc_info=True)
                feedback_collection['sources'][source_name] = {
                    'data': None,
                    'quality': 0.0,
                    'error': str(e)
                }
        
        return feedback_collection
    
    def fuse_feedback(self, feedback_collection: Dict[str, Any]) -> Dict[str, Any]:
        """
        Weighted fusion of multi-source feedback
        
        Args:
            feedback_collection: Output from collect_all_feedback()
        
        Returns:
            Fused feedback with aggregated metrics
        """
        sources = feedback_collection['sources']
        
        # Weighted quality aggregation
        total_weight = 0.0
        weighted_quality = 0.0
        
        for source_name, source_data in sources.items():
            if source_data.get('quality') is not None:
                weight = self.source_weights[source_name]
                quality = source_data['quality']
                
                weighted_quality += weight * quality
                total_weight += weight
        
        overall_quality = weighted_quality / total_weight if total_weight > 0 else 0.5
        
        fused = {
            'timestamp': feedback_collection['timestamp'],
            'overall_quality': overall_quality,
            'source_contributions': {},
            'context': feedback_collection['context']
        }
        
        # Calculate each source's contribution
        for source_name, source_data in sources.items():
            if source_data.get('quality') is not None:
                contribution = (self.source_weights[source_name] * source_data['quality']) / total_weight if total_weight > 0 else 0.0
                fused['source_contributions'][source_name] = {
                    'contribution': contribution,
                    'quality': source_data['quality'],
                    'weight': self.source_weights[source_name]
                }
        
        logger.info(f"Fused feedback: overall_quality={overall_quality:.3f}")
        return fused
    
    def update_weights(self, feedback_collection: Dict[str, Any], outcome_quality: float):
        """
        Learn which feedback sources are most valuable
        
        Uses online gradient descent to update weights based on outcome quality
        
        Args:
            feedback_collection: Recent feedback collection
            outcome_quality: How good was the outcome (0.0 to 1.0)
        """
        sources = feedback_collection['sources']
        
        # Calculate gradients (source quality vs outcome quality)
        gradients = {}
        for source_name, source_data in sources.items():
            if source_data.get('quality') is not None:
                # Gradient: how well did this source predict the outcome?
                prediction_error = outcome_quality - source_data['quality']
                gradients[source_name] = prediction_error * source_data['quality']
        
        # Update weights
        for source_name, gradient in gradients.items():
            # Gradient ascent (positive gradient = increase weight)
            update = self.weight_learning_rate * gradient
            self.source_weights[source_name] += update
        
        # Normalize weights to sum to 1.0
        total = sum(self.source_weights.values())
        if total > 0:
            for source_name in self.source_weights:
                self.source_weights[source_name] /= total
        
        logger.info("Updated feedback weights:")
        for source_name, weight in self.source_weights.items():
            logger.info(f"  {source_name}: {weight:.4f}")
    
    def detect_drift(self, recent_feedback: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        Generic drift detection across feedback sources
        
        Args:
            recent_feedback: List of recent feedback collections
        
        Returns:
            Drift analysis with severity
        """
        if len(recent_feedback) < 2:
            return {'drift_score': 0.0, 'severity': 'STABLE', 'retraining_needed': False}
        
        # Compare recent vs older feedback quality distributions
        mid = len(recent_feedback) // 2
        older = recent_feedback[:mid]
        recent = recent_feedback[mid:]
        
        # Calculate quality drift
        older_qualities = [f.get('overall_quality', 0.5) for f in older]
        recent_qualities = [f.get('overall_quality', 0.5) for f in recent]
        
        older_mean = np.mean(older_qualities)
        recent_mean = np.mean(recent_qualities)
        
        # Drift = normalized difference
        drift_score = abs(recent_mean - older_mean) / (older_mean + 0.001)
        drift_score = min(1.0, drift_score)
        
        # Classify severity
        if drift_score > 0.5:
            severity = 'CRITICAL'
        elif drift_score > 0.3:
            severity = 'HIGH'
        elif drift_score > 0.15:
            severity = 'MODERATE'
        else:
            severity = 'STABLE'
        
        retraining_needed = drift_score > self.drift_threshold
        
        logger.info(f"Drift detected: {drift_score:.3f} ({severity})")
        
        return {
            'drift_score': drift_score,
            'severity': severity,
            'retraining_needed': retraining_needed,
            'older_mean': older_mean,
            'recent_mean': recent_mean
        }
    
    def should_retrain(self, drift_analysis: Dict[str, Any], performance_degraded: bool = False) -> bool:
        """
        Generic retraining decision logic
        
        Args:
            drift_analysis: Output from detect_drift()
            performance_degraded: External performance indicator
        
        Returns:
            True if models should be retrained
        """
        reasons = []
        
        if drift_analysis['retraining_needed']:
            reasons.append(f"High drift ({drift_analysis['drift_score']:.3f})")
        
        if performance_degraded:
            reasons.append("Performance degradation detected")
        
        # Check if enough samples accumulated
        if len(self.feedback_history) < self.min_feedback_samples:
            logger.info(f"Not enough samples ({len(self.feedback_history)} < {self.min_feedback_samples})")
            return False
        
        decision = len(reasons) > 0
        
        if decision:
            logger.warning(f"Retraining triggered: {', '.join(reasons)}")
        else:
            logger.info("Models stable - no retraining needed")
        
        return decision
    
    def run_learning_cycle(self, context: Dict[str, Any], outcome_quality: Optional[float] = None) -> Dict[str, Any]:
        """
        Execute one complete learning cycle
        
        Paper 3 Implementation:
        1. Collect feedback from all sources
        2. Fuse feedback with learned weights
        3. Detect drift
        4. Update weights based on outcome
        5. Trigger retraining if needed
        
        Args:
            context: Current system context
            outcome_quality: Optional outcome quality (for weight learning)
        
        Returns:
            Cycle report
        """
        logger.info("\n" + "="*80)
        logger.info("GENERIC CONTINUOUS LEARNING CYCLE")
        logger.info("="*80)
        
        # STAGE 1: Collect feedback
        logger.info("Stage 1/5: Collecting feedback from all sources...")
        feedback_collection = self.collect_all_feedback(context)
        
        # STAGE 2: Fuse feedback
        logger.info("Stage 2/5: Fusing multi-source feedback...")
        fused_feedback = self.fuse_feedback(feedback_collection)
        
        # Store in history
        self.feedback_history.append(fused_feedback)
        if len(self.feedback_history) > 100:
            self.feedback_history.pop(0)
        
        # STAGE 3: Detect drift
        logger.info("Stage 3/5: Detecting concept drift...")
        drift_analysis = self.detect_drift(self.feedback_history[-20:])
        
        # STAGE 4: Update weights (if outcome provided)
        if outcome_quality is not None:
            logger.info("Stage 4/5: Updating feedback weights...")
            self.update_weights(feedback_collection, outcome_quality)
        else:
            logger.info("Stage 4/5: Skipping weight update (no outcome provided)")
        
        # STAGE 5: Retraining decision
        logger.info("Stage 5/5: Evaluating retraining need...")
        should_retrain = self.should_retrain(drift_analysis)
        
        report = {
            'timestamp': datetime.now().isoformat(),
            'context': context,
            'fused_feedback': fused_feedback,
            'drift_analysis': drift_analysis,
            'retraining_triggered': should_retrain,
            'feedback_weights': dict(self.source_weights)
        }
        
        logger.info("="*80)
        logger.info("CYCLE COMPLETE")
        logger.info("="*80 + "\n")
        
        return report
    
    def get_status(self) -> Dict[str, Any]:
        """Get current learner status"""
        return {
            'registered_sources': list(self.feedback_sources.keys()),
            'source_weights': dict(self.source_weights),
            'feedback_history_size': len(self.feedback_history),
            'min_samples_needed': self.min_feedback_samples,
            'ready_to_retrain': len(self.feedback_history) >= self.min_feedback_samples
        }


# Example: Domain-specific feedback sources

class TestResultsFeedbackSource(FeedbackSource):
    """
    Example: Feedback from security test results
    """
    
    def __init__(self, test_result_collector):
        self.collector = test_result_collector
    
    def collect_feedback(self, context: Dict[str, Any]) -> Dict[str, Any]:
        target = context.get('target')
        
        # Collect recent test results for target
        results = self.collector.get_recent_results(hours=24)
        
        findings = []
        for result in results:
            if result.get('target') == target:
                findings.append({
                    'severity': result.get('severity'),
                    'confidence': result.get('confidence', 0.5),
                    'false_positive': result.get('false_positive', False)
                })
        
        return {
            'findings_count': len(findings),
            'critical_count': sum(1 for f in findings if f['severity'] == 'Critical'),
            'high_count': sum(1 for f in findings if f['severity'] == 'High'),
            'false_positive_rate': sum(1 for f in findings if f['false_positive']) / max(len(findings), 1),
            'avg_confidence': np.mean([f['confidence'] for f in findings]) if findings else 0.5
        }
    
    def calculate_quality(self, feedback: Dict[str, Any]) -> float:
        # High quality = many findings, low false positives
        findings = feedback.get('findings_count', 0)
        fp_rate = feedback.get('false_positive_rate', 1.0)
        
        quality = (findings / 10.0) * (1.0 - fp_rate)
        return min(1.0, quality)


class ThreatIntelFeedbackSource(FeedbackSource):
    """
    Example: Feedback from threat intelligence
    """
    
    def __init__(self, threat_collector):
        self.collector = threat_collector
    
    def collect_feedback(self, context: Dict[str, Any]) -> Dict[str, Any]:
        target = context.get('target')
        
        # Collect relevant threats
        threats = self.collector.collect_threats(target)
        
        return {
            'cve_count': len(threats.get('cves', [])),
            'critical_cves': threats.get('critical_cves', 0),
            'high_cves': threats.get('high_cves', 0),
            'avg_cvss': threats.get('avg_cvss', 0.0),
            'trending_attacks': len(threats.get('trending_attacks', []))
        }
    
    def calculate_quality(self, feedback: Dict[str, Any]) -> float:
        # High quality = many critical/high CVEs
        critical = feedback.get('critical_cves', 0)
        high = feedback.get('high_cves', 0)
        
        quality = (critical * 0.2 + high * 0.1)
        return min(1.0, quality)


# # Usage Example
# if __name__ == "__main__":
#     # Initialize generic learner
#     config = {
#         'min_samples': 5,
#         'drift_threshold': 0.3,
#         'learning_rate': 0.1
#     }
    
#     learner = GenericContinuousLearner(config)
    
#     # Register domain-specific feedback sources
#     # (without exposing internal implementations)
#     from modules.data_collection.data_collector import TestResultCollector
#     from modules.data_collection.threat_intel_collector import ThreatIntelCollector
    
#     test_source = TestResultsFeedbackSource(TestResultCollector())
#     threat_source = ThreatIntelFeedbackSource(ThreatIntelCollector())
    
#     learner.register_feedback_source('test_results', test_source, initial_weight=0.30)
#     learner.register_feedback_source('threat_intel', threat_source, initial_weight=0.30)
    
#     # Run learning cycle
#     context = {'target': 'http://example.com', 'timestamp': datetime.now().isoformat()}
    
#     report = learner.run_learning_cycle(context, outcome_quality=0.75)
    
#     print("\nLearning Cycle Report:")
#     print(f"Fused Quality: {report['fused_feedback']['overall_quality']:.3f}")
#     print(f"Drift Score: {report['drift_analysis']['drift_score']:.3f}")
#     print(f"Retraining: {report['retraining_triggered']}")
#     print(f"\nCurrent Weights: {report['feedback_weights']}")