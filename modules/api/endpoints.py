# modules/api/endpoints.py
from flask import Flask, request, jsonify
from flask_cors import CORS
import logging
from datetime import datetime
from main import ThreatLearningSystem

logger = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app)

# Initialize system
try:
    system = ThreatLearningSystem()
except Exception as e:
    logger.error(f"Failed to initialize system: {str(e)}")
    system = None


@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy' if system else 'degraded',
        'timestamp': datetime.now().isoformat()
    })


@app.route('/api/v1/assessment', methods=['POST'])
def run_assessment():
    """Execute security assessment"""
    try:
        data = request.json
        target = data.get('target')
        
        if not target:
            return jsonify({'error': 'Target URL required'}), 400
        
        config = data.get('config', {})
        
        results = system.run_security_assessment(target, config)
        
        return jsonify({
            'status': 'success',
            'data': results
        })
    
    except Exception as e:
        logger.error(f"Assessment error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/assessment/<target>', methods=['GET'])
def get_assessment_history(target):
    """Get assessment history for target"""
    try:
        query = """
            SELECT * FROM test_execution_log 
            WHERE target = %s
            ORDER BY timestamp DESC
            LIMIT 50
        """
        results = system.db.fetch_query(query, (target,))
        
        return jsonify({
            'target': target,
            'assessments': [dict(r) for r in results]
        })
    
    except Exception as e:
        logger.error(f"History retrieval error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/weights', methods=['GET'])
def get_feedback_weights():
    """Get current feedback weights"""
    try:
        weights = system.adaptive_weighting.feedback_sources
        
        return jsonify({
            'weights': weights,
            'timestamp': datetime.now().isoformat()
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/weights', methods=['POST'])
def update_feedback_weights():
    """Update feedback weights with new feedback batch"""
    try:
        data = request.json
        feedback_batch = data.get('feedback_batch', [])
        outcome_quality = data.get('outcome_quality', 0.5)
        
        if not feedback_batch:
            return jsonify({'error': 'Feedback batch required'}), 400
        
        updated_weights = system.adaptive_weighting.update_weights(
            feedback_batch,
            outcome_quality
        )
        
        return jsonify({
            'status': 'updated',
            'weights': updated_weights,
            'outcome_quality': outcome_quality
        })
    
    except Exception as e:
        logger.error(f"Weight update error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/drift', methods=['GET'])
def get_drift_status():
    """Get current drift status"""
    try:
        history = system.context_learner.stability_history[-10:]
        
        if history:
            recent_drift = history[-1]['drift_score']
            stability = history[-1]['stability']
        else:
            recent_drift = 0.0
            stability = 1.0
        
        return jsonify({
            'recent_drift': recent_drift,
            'stability': stability,
            'learning_rate': system.context_learner.learning_rate,
            'timestamp': datetime.now().isoformat()
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/risk/<target>', methods=['GET'])
def predict_risk(target):
    """Predict risk for target"""
    try:
        features = {
            'critical_count': request.args.get('critical', 0, type=int),
            'high_count': request.args.get('high', 0, type=int),
            'medium_count': request.args.get('medium', 0, type=int),
            'outdated_libs': request.args.get('outdated_libs', 0, type=int),
            'drift_score': system.context_learner.stability_history[-1]['drift_score'] if system.context_learner.stability_history else 0.0,
            'recent_cves': request.args.get('recent_cves', 0, type=int)
        }
        
        risk_prediction = system.risk_predictor.predict_vulnerability_risk(
            target,
            features
        )
        
        return jsonify(risk_prediction)
    
    except Exception as e:
        logger.error(f"Risk prediction error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/metrics', methods=['GET'])
def get_performance_metrics():
    """Get performance metrics"""
    try:
        history = system.performance_monitor.metrics_history[-20:]
        
        return jsonify({
            'metrics': history,
            'current': history[-1] if history else {}
        })
    
    except Exception as e:
        return jsonify({'error': str(e)}), 500


@app.route('/api/v1/report', methods=['POST'])
def generate_report():
    """Generate assessment report"""
    try:
        data = request.json
        results = data.get('results', {})
        
        report = system.generate_report(results)
        
        return jsonify({
            'report': report,
            'timestamp': datetime.now().isoformat()
        })
    
    except Exception as e:
        logger.error(f"Report generation error: {str(e)}")
        return jsonify({'error': str(e)}), 500


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({'error': 'Endpoint not found'}), 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors"""
    logger.error(f"Server error: {str(error)}")
    return jsonify({'error': 'Internal server error'}), 500


if __name__ == '__main__':
    app.run(
        host='0.0.0.0',
        port=5000,
        debug=True
    )
