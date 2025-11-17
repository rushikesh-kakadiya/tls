# IMPLEMENTATION_GUIDE.md

# Complete Implementation Guide for Threat Learning System

## Overview

This guide provides step-by-step instructions for implementing the Threat Learning System using Python and PostgreSQL. The system implements a three-layer meta-learning architecture for continuous learning in cybersecurity validation.

## Prerequisites

Before starting, ensure you have:

- **Python 3.8 or higher**
- **PostgreSQL 12 or higher**
- **pip (Python package manager)**
- **Git** (for version control)
- **Virtual environment (venv or conda)**

## Quick Start (5 Minutes)

### 1. Clone and Setup

```bash
# Clone repository
git clone <repository-url>
cd threat_learning_system

# Create virtual environment
python -m venv venv

# Activate virtual environment
# On Windows:
venv\Scripts\activate
# On Linux/Mac:
source venv/bin/activate

# Install dependencies
pip install -r requirements.txt
```

### 2. Configure Database

```bash
# Copy environment template
cp .env.example .env

# Edit .env with PostgreSQL credentials
# Edit .env file and set:
# DB_HOST=localhost
# DB_PORT=5432
# DB_NAME=threat_learning
# DB_USER=postgres
# DB_PASSWORD=your_password
```

### 3. Initialize System

```bash
# Run setup script
python setup.py

# Or manually initialize:
python -c "from config.database import get_db_manager; db = get_db_manager(); db.connect(); db.initialize_schema()"
```

### 4. Run System

```bash
# Run main system
python main.py

# Or run API server
python modules/api/endpoints.py
```

## Detailed Implementation Steps

### Step 1: Database Setup (PostgreSQL)

#### Create Database

```sql
-- Connect to PostgreSQL as admin
psql -U postgres

-- Create database
CREATE DATABASE threat_learning;

-- Create user (optional)
CREATE USER threat_learning_user WITH PASSWORD 'secure_password';

-- Grant privileges
GRANT ALL PRIVILEGES ON DATABASE threat_learning TO threat_learning_user;

-- Connect to new database
\c threat_learning

-- Verify connection
SELECT datname FROM pg_database WHERE datname = 'threat_learning';
```

#### Verify Schema Creation

```sql
-- Check tables created
SELECT tablename FROM pg_tables WHERE schemaname = 'public';

-- Expected tables:
-- - test_results
-- - threat_intelligence
-- - environment_snapshots
-- - learning_history
-- - feedback_samples
-- - model_performance
-- - test_execution_log
```

### Step 2: Python Environment Setup

#### Create Virtual Environment

```bash
# Create venv
python -m venv venv

# Activate venv
source venv/bin/activate  # Linux/Mac
venv\Scripts\activate     # Windows

# Verify activation (prompt should show (venv))
which python  # Should show venv path
```

#### Install Dependencies

```bash
# Upgrade pip
pip install --upgrade pip

# Install requirements
pip install -r requirements.txt

# Verify key packages
python -c "import psycopg2, sklearn, numpy, pandas; print('All packages installed!')"
```

### Step 3: Configuration

#### Environment Variables

Create `.env` file:

```env
# Database Configuration
DB_HOST=localhost
DB_PORT=5432
DB_NAME=threat_learning
DB_USER=postgres
DB_PASSWORD=your_secure_password

# Redis Configuration (optional)
REDIS_HOST=localhost
REDIS_PORT=6379
REDIS_DB=0

# API Configuration
API_HOST=0.0.0.0
API_PORT=5000
DEBUG=False

# Learning Configuration
INITIAL_LR=0.01
MAX_LR=0.1
MIN_LR=0.001
DRIFT_HIGH=0.7
DRIFT_MODERATE=0.4
BATCH_SIZE=32

# Logging
LOG_LEVEL=INFO
LOG_FILE=logs/system.log
```

#### Update config/settings.py

```python
# The configuration is already set up to read from .env
# No changes needed unless you want to customize paths
```

### Step 4: Module Implementation

#### Module 1: Data Collection

The data collection layer is responsible for gathering security signals:

**Key Components:**
- `TestResultCollector`: Normalizes scan results (ZAP, Nikto, Burp)
- `ThreatIntelCollector`: Fetches CVEs and threat data
- `EnvironmentMonitor`: Tracks environment changes

**Usage Example:**

```python
from modules.data_collection.test_collector import TestResultCollector
from config.database import get_db_manager

# Initialize
db = get_db_manager()
db.connect()
collector = TestResultCollector()

# Collect ZAP results
zap_results = {
    'alerts': [
        {
            'alert': 'SQL Injection',
            'url': 'https://example.com',
            'riskcode': 'High',
            'confidence': 75,
            'alertid': '40018'
        }
    ]
}

findings = collector.collect_from_zap('scan_001', zap_results)
```

#### Module 2: Meta-Learning Engine

The meta-learning layer learns how to optimize learning from feedback:

**Key Components:**
- `AdaptiveFeedbackWeighting`: Learns optimal source weights
- `ContextAwareLearner`: Adapts learning rate
- `DriftDetector`: Detects environment changes

**Usage Example:**

```python
from modules.meta_learning.adaptive_feedback_weighting import AdaptiveFeedbackWeighting
from modules.meta_learning.context_aware_learner import ContextAwareLearner

# Initialize
weighting = AdaptiveFeedbackWeighting()
learner = ContextAwareLearner()

# Prepare feedback
feedback_batch = [
    {
        'test_results': {'score': 0.8},
        'threat_intel': {'score': 0.6},
        'remediation': {'effectiveness': 0.7},
        'environment': {'stability': 0.5}
    }
]

# Update weights
outcome_quality = 0.85  # How well did predictions work?
weighting.update_weights(feedback_batch, outcome_quality)

# Fuse feedback with learned weights
fused = weighting.weighted_feedback_fusion(feedback_batch[0])

# Detect drift and adapt learning rate
drift_score = learner.detect_environment_change(current_state, history)
new_lr = learner.adapt_learning_rate(drift_score)
```

#### Module 3: Task-Specific Learning

Task-specific models for security decisions:

**Key Components:**
- `RiskPredictor`: Predicts vulnerability risk
- `TestSelectionOptimizer`: Prioritizes tests
- `ResourceAllocator`: Allocates resources

**Usage Example:**

```python
from modules.task_learning.risk_predictor import RiskPredictor
from modules.task_learning.test_selection_optimizer import TestSelectionOptimizer

# Initialize
risk_predictor = RiskPredictor()
test_optimizer = TestSelectionOptimizer()

# Predict risk
features = {
    'critical_count': 2,
    'high_count': 5,
    'medium_count': 10,
    'outdated_libs': 3,
    'drift_score': 0.4,
    'recent_cves': 1
}

risk = risk_predictor.predict_vulnerability_risk('https://example.com', features)

# Prioritize tests
available_tests = [
    {'name': 'sql_injection', 'coverage': 0.8, 'resource_cost': 1},
    {'name': 'xss', 'coverage': 0.7, 'resource_cost': 1},
]

test_plan = test_optimizer.prioritize_tests(
    available_tests,
    {'sql_injection': 0.9, 'xss': 0.7},
    {'max_duration': 8, 'max_concurrent': 3}
)
```

#### Module 4: Performance Monitoring

Track model performance over time:

**Usage Example:**

```python
from modules.evaluation.performance_monitor import PerformanceMonitor

monitor = PerformanceMonitor()

# Calculate metrics
y_true = [0, 1, 1, 0, 1]
y_pred = [0, 1, 0, 0, 1]
y_pred_proba = [0.1, 0.9, 0.4, 0.2, 0.8]

metrics = monitor.calculate_metrics(y_true, y_pred, y_pred_proba)
# Returns: {accuracy: 0.8, precision: 0.66, recall: 0.66, f1: 0.66, auc_roc: 0.75}

# Store metrics
monitor.store_metrics('model_v1', metrics)

# Check degradation
degraded = monitor.detect_performance_degradation(threshold=0.05)
```

### Step 5: Running the System

#### Option 1: Run Main System

```bash
python main.py
```

This will:
1. Initialize all modules
2. Connect to PostgreSQL
3. Run a sample security assessment
4. Display comprehensive report

Expected output:
```
╔════════════════════════════════════════════════════════════╗
║         THREAT LEARNING SYSTEM - ASSESSMENT REPORT        ║
╚════════════════════════════════════════════════════════════╝

Target: https://example.com
Timestamp: 2024-01-15T10:30:45.123456

...assessment results...
```

#### Option 2: Run API Server

```bash
python modules/api/endpoints.py
```

This will:
1. Start Flask server on port 5000
2. Enable REST API endpoints
3. Allow remote integration

Test with:
```bash
curl http://localhost:5000/health
```

### Step 6: Integration Examples

#### Example 1: Integrate with OWASP ZAP

```python
from modules.data_collection.test_collector import TestResultCollector
import requests

collector = TestResultCollector()

# Fetch ZAP results via API
zap_api_url = "http://localhost:8080/JSON/core/action/getAlerts/"
response = requests.get(zap_api_url)
zap_results = response.json()

# Process results
findings = collector.collect_from_zap('zap_scan_1', zap_results)
```

#### Example 2: Continuous Assessment Loop

```python
from main import ThreatLearningSystem
import time

system = ThreatLearningSystem()
targets = ['https://example1.com', 'https://example2.com']
config = {'max_duration': 8, 'max_concurrent_tests': 3}

while True:
    for target in targets:
        # Run assessment
        results = system.run_security_assessment(target, config)
        
        # Extract feedback
        risk = results['stages']['risk_prediction']
        
        # Learn from feedback
        if risk['risk_score'] > 0.7:
            print(f"High risk detected for {target}")
    
    # Wait before next cycle
    time.sleep(3600)  # 1 hour
```

#### Example 3: Custom Test Plugin

```python
class CustomSecurityTest:
    def __init__(self, name):
        self.name = name
    
    def execute(self, target):
        # Your custom test logic
        return {
            'findings': [],
            'status': 'completed'
        }

# Register with orchestrator
from modules.orchestration.test_orchestrator import TestOrchestrator
orchestrator = TestOrchestrator()
# Add custom test to available tests
```

## Monitoring and Maintenance

### Check System Health

```bash
# View logs
tail -f logs/threat_learning.log

# Check database
psql -U postgres -d threat_learning -c "SELECT COUNT(*) FROM test_results;"

# API health check
curl http://localhost:5000/health
```

### Database Backup

```bash
# Full backup
pg_dump -U postgres threat_learning > backup.sql

# Restore from backup
psql -U postgres threat_learning < backup.sql
```

### Performance Tuning

```sql
-- Add indexes for common queries
CREATE INDEX idx_test_results_target ON test_results(target);
CREATE INDEX idx_test_results_timestamp ON test_results(timestamp);
CREATE INDEX idx_threat_intel_cvss ON threat_intelligence(cvss_score);

-- Analyze query performance
EXPLAIN ANALYZE SELECT * FROM test_results WHERE target = 'example.com';
```

## Troubleshooting

### Common Issues

| Issue | Solution |
|-------|----------|
| `ModuleNotFoundError` | Ensure all `__init__.py` files exist in packages |
| `psycopg2.OperationalError` | Check PostgreSQL credentials in `.env` |
| `Out of Memory` | Increase batch size limits in config |
| `Drift Detector Errors` | Ensure sufficient historical data (>10 samples) |
| `API Port Already in Use` | Change `API_PORT` in `.env` |

### Debug Mode

```python
# Add to main.py
import logging
logging.basicConfig(level=logging.DEBUG)

# This will show detailed debug information
```

## Testing

```bash
# Unit tests (create tests/test_*.py)
python -m pytest tests/

# Integration test
python -c "
from main import ThreatLearningSystem
system = ThreatLearningSystem()
results = system.run_security_assessment('test.com', {})
assert results['status'] != 'FAILED'
print('Integration test passed!')
"
```

## Next Steps

1. **Customize for Your Use Case**
   - Add specific security tests
   - Integrate with your tools
   - Configure thresholds

2. **Deploy**
   - Use Docker/Kubernetes
   - Set up monitoring
   - Configure backup/recovery

3. **Extend**
   - Add more feedback sources
   - Implement federated learning
   - Build UI dashboard

## Getting Help

- Check README.md for overview
- Review code comments for implementation details
- Check logs for error messages
- Verify database connectivity
- Test individual modules in isolation

## Additional Resources

- [PostgreSQL Documentation](https://www.postgresql.org/docs/)
- [scikit-learn Documentation](https://scikit-learn.org/)
- [Flask Documentation](https://flask.palletsprojects.com/)
- [OWASP Testing Guide](https://owasp.org/www-project-web-security-testing-guide/)
