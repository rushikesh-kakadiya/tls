# modules/evaluation/comprehensive_evaluator.py

import numpy as np
import logging
from datetime import datetime
from sklearn.metrics import (accuracy_score, precision_score, recall_score, 
                           f1_score, roc_auc_score, confusion_matrix, 
                           classification_report, roc_curve, auc)
from config.database import get_db_manager


logger = logging.getLogger(__name__)


class ComprehensiveEvaluator:
    """
    Comprehensive model evaluation and reporting
    Calculates and displays all metrics for IEEE paper
    """
    
    def __init__(self):
        self.db = get_db_manager()
        self.metrics_history = []
    
    def evaluate_model(self, y_true, y_pred, y_pred_proba=None, model_name="RiskPredictor"):
        """
        Comprehensive model evaluation
        
        Args:
            y_true: True labels
            y_pred: Predicted labels
            y_pred_proba: Prediction probabilities (for AUC-ROC)
            model_name: Name of model being evaluated
            
        Returns:
            Dictionary with all metrics
        """
        
        try:
            logger.info(f"Evaluating model: {model_name}")
            
            metrics = {
                'timestamp': datetime.now().isoformat(),
                'model_name': model_name,
                'sample_size': len(y_true),
                'class_distribution': np.bincount(y_true).tolist()
            }
            
            # Basic metrics
            metrics['accuracy'] = accuracy_score(y_true, y_pred)
            metrics['precision'] = precision_score(y_true, y_pred, zero_division=0)
            metrics['recall'] = recall_score(y_true, y_pred, zero_division=0)
            metrics['f1_score'] = f1_score(y_true, y_pred, zero_division=0)
            
            # AUC-ROC if probabilities available
            if y_pred_proba is not None:
                try:
                    metrics['auc_roc'] = roc_auc_score(y_true, y_pred_proba)
                except:
                    metrics['auc_roc'] = None
            else:
                metrics['auc_roc'] = None
            
            # Confusion matrix
            cm = confusion_matrix(y_true, y_pred)
            metrics['confusion_matrix'] = cm.tolist()
            
            # Calculate derived metrics
            tn, fp, fn, tp = cm.ravel() if cm.size == 4 else [0, 0, 0, 0]
            metrics['true_positive'] = int(tp)
            metrics['true_negative'] = int(tn)
            metrics['false_positive'] = int(fp)
            metrics['false_negative'] = int(fn)
            
            metrics['true_positive_rate'] = tp / (tp + fn) if (tp + fn) > 0 else 0
            metrics['true_negative_rate'] = tn / (tn + fp) if (tn + fp) > 0 else 0
            metrics['false_positive_rate'] = fp / (fp + tn) if (fp + tn) > 0 else 0
            metrics['false_negative_rate'] = fn / (fn + tp) if (fn + tp) > 0 else 0
            
            # Store in history
            self.metrics_history.append(metrics)
            
            logger.info(f"Evaluation complete - Accuracy: {metrics['accuracy']:.4f}, F1: {metrics['f1_score']:.4f}")
            
            return metrics
        
        except Exception as e:
            logger.error(f"Error evaluating model: {str(e)}")
            import traceback
            traceback.print_exc()
            return {}
    
    def print_evaluation_report(self, metrics):
        """Print formatted evaluation report - Single output only"""
        
        if not metrics:
            logger.warning("No metrics to report")
            return
        
        try:
            # Safely get values with defaults
            model_name = metrics.get('model_name', 'Unknown')
            timestamp = metrics.get('timestamp', 'N/A')
            sample_size = metrics.get('sample_size', 0)
            accuracy = metrics.get('accuracy', 0.0)
            precision = metrics.get('precision', 0.0)
            recall = metrics.get('recall', 0.0)
            f1_score_val = metrics.get('f1_score', 0.0)
            auc_roc = metrics.get('auc_roc', None)
            tpr = metrics.get('true_positive_rate', 0.0)
            tnr = metrics.get('true_negative_rate', 0.0)
            fpr = metrics.get('false_positive_rate', 0.0)
            fnr = metrics.get('false_negative_rate', 0.0)
            
            # Get confusion matrix values
            tn = metrics.get('true_negative', 0)
            fp = metrics.get('false_positive', 0)
            fn = metrics.get('false_negative', 0)
            tp = metrics.get('true_positive', 0)
            
            # Safely get class distribution
            class_dist = metrics.get('class_distribution', [0, 0])
            low_risk = class_dist[0] if len(class_dist) > 0 else 0
            high_risk = class_dist[1] if len(class_dist) > 1 else 0
            
            auc_str = f"{auc_roc:.4f}" if auc_roc is not None else "N/A"
            
            report = f"""
================================================================================
    MODEL EVALUATION REPORT
================================================================================

Model: {model_name}
Timestamp: {timestamp}
Sample Size: {sample_size}

================================================================================
    PERFORMANCE METRICS
================================================================================

Classification Accuracy:        {accuracy:.4f}
Precision (TP/TP+FP):          {precision:.4f}
Recall/Sensitivity (TP/TP+FN): {recall:.4f}
Specificity (TN/TN+FP):        {tnr:.4f}
F1-Score (Harmonic Mean):      {f1_score_val:.4f}

ROC-AUC Score:                 {auc_str}

================================================================================
    ERROR RATES
================================================================================

False Positive Rate (FPR):     {fpr:.4f}
False Negative Rate (FNR):     {fnr:.4f}

================================================================================
    CONFUSION MATRIX
================================================================================

                    Predicted Negative | Predicted Positive
Actual Negative     {tn:6d}            | {fp:6d}
Actual Positive     {fn:6d}            | {tp:6d}

Class Distribution: Low Risk = {low_risk}, High Risk = {high_risk}

================================================================================
            """
            
            # Print only once - no logger.info to avoid duplication
            print(report)
        
        except Exception as e:
            logger.error(f"Error printing evaluation report: {str(e)}")
            import traceback
            traceback.print_exc()
            print("Error: Could not generate report")