# modules/evaluation/performance_monitor.py
import logging
from datetime import datetime
from config.database import get_db_manager
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

logger = logging.getLogger(__name__)

class PerformanceMonitor:
    """Monitors and tracks model performance metrics"""
    
    def __init__(self):
        self.db = get_db_manager()
        self.metrics_history = []
    
    def calculate_metrics(self, y_true, y_pred, y_pred_proba=None):
        """
        Calculate comprehensive performance metrics
        
        Args:
            y_true: Ground truth labels
            y_pred: Predicted labels
            y_pred_proba: Prediction probabilities for AUC calculation
        
        Returns:
            Dictionary of metrics
        """
        try:
            metrics = {
                'accuracy': accuracy_score(y_true, y_pred),
                'precision': precision_score(y_true, y_pred, zero_division=0),
                'recall': recall_score(y_true, y_pred, zero_division=0),
                'f1_score': f1_score(y_true, y_pred, zero_division=0),
            }
            
            if y_pred_proba is not None:
                try:
                    metrics['auc_roc'] = roc_auc_score(y_true, y_pred_proba)
                except:
                    metrics['auc_roc'] = None
            else:
                metrics['auc_roc'] = None
            
            metrics['timestamp'] = datetime.now().isoformat()
            self.metrics_history.append(metrics)
            
            logger.info(f"Calculated metrics - Accuracy: {metrics['accuracy']:.3f}, "
                       f"F1: {metrics['f1_score']:.3f}")
            
            return metrics
        
        except Exception as e:
            logger.error(f"Error calculating metrics: {str(e)}")
            return {}
    
    def store_metrics(self, model_version, metrics):
        """Store metrics in database"""
        try:
            query = """
                INSERT INTO model_performance 
                (timestamp, model_version, accuracy, precision, recall, f1_score, auc_roc)
                VALUES (%s, %s, %s, %s, %s, %s, %s)
            """
            
            params = (
                datetime.now().isoformat(),
                model_version,
                metrics.get('accuracy', 0),
                metrics.get('precision', 0),
                metrics.get('recall', 0),
                metrics.get('f1_score', 0),
                metrics.get('auc_roc', 0)
            )
            
            self.db.execute_query(query, params)
            logger.debug(f"Stored metrics for model {model_version}")
        
        except Exception as e:
            logger.error(f"Error storing metrics: {str(e)}")
    
    def get_performance_trend(self, model_version, limit=50):
        """Get performance trend over time"""
        try:
            query = """
                SELECT * FROM model_performance 
                WHERE model_version = %s
                ORDER BY timestamp DESC
                LIMIT %s
            """
            results = self.db.fetch_query(query, (model_version, limit))
            return results
        except Exception as e:
            logger.error(f"Error fetching performance trend: {str(e)}")
            return []
    
    def detect_performance_degradation(self, threshold=0.05):
        """
        Detects if model performance has degraded
        
        Args:
            threshold: Acceptable performance drop
        
        Returns:
            Boolean indicating degradation
        """
        if len(self.metrics_history) < 2:
            return False
        
        recent_f1 = self.metrics_history[-1].get('f1_score', 0)
        previous_f1 = self.metrics_history[-2].get('f1_score', 0)
        
        degradation = previous_f1 - recent_f1
        
        if degradation > threshold:
            logger.warning(f"Performance degradation detected: {degradation:.3f}")
            return True
        
        return False