# README.md

# Threat Learning System - Continuous Learning in Cybersecurity Validation

A meta-learning framework implementing adaptive feedback-driven continuous learning for security validation and offensive security systems. This system learns how to learn from security feedback, making it tool-agnostic, transferable across domains, and self-improving over time.

## Project Overview

### Core Innovation: Three-Layer Learning Architecture

```
┌─────────────────────────────────────────────────────┐
│         Layer 3: Meta-Learning Layer                │
│  "Learning how to learn from security feedback"     │
│  - Adaptive feedback weighting                      │
│  - Context-aware learning rate adaptation           │
│  - Transfer learning across domains                 │
└─────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────┐
│         Layer 2: Task-Specific Learning             │
│  "Solving specific security problems"               │
│  - Test selection optimization                      │
│  - Risk prediction                                  │
│  - Resource allocation                              │
└─────────────────────────────────────────────────────┘
                          ↓
┌─────────────────────────────────────────────────────┐
│         Layer 1: Feedback Integration               │
│  "Collecting and processing security signals"       │
│  - Test results                                     │
│  - Threat intelligence                              │
│  - Environment changes                              │
└─────────────────────────────────────────────────────┘
```

## Features

### 1. **Adaptive Feedback Weighting** (Primary Contribution)
- Meta-learner that determines optimal feedback source weights
- Learns which feedback sources lead to better decisions
- Dynamically weights: Test Results, Threat Intelligence, Remediation, Environment

### 2. **Context-Aware Learning Rate Adaptation** (Secondary Contribution)
- Detects environment changes using drift detection
- High drift  Aggressive learning (environment changed)
- Low drift  Conservative learning (stable, avoid overfitting)
- Implements KS-test, ADWIN, and DRIFTS drift detection methods

### 3. **Cross-Domain Knowledge Transfer** (Tertiary Contribution)
- Transfers learned patterns between security contexts
- Bootstrap learning in new domains with shared knowledge
- Domain-invariant feature extraction

## System Architecture

### Modules

#### Data Collection (`modules/data_collection/`)
- **TestResultCollector**: Normalizes results from OWASP ZAP, Nikto, Burp Suite
- **ThreatIntelCollector**: Fetches CVEs from NVD, trending attacks
- **EnvironmentMonitor**: Tracks tech stack, services, configuration changes

#### Meta-Learning (`modules/meta_learning/`)
- **AdaptiveFeedbackWeighting**: Random Forest-based weight optimization
- **ContextAwareLearner**: Dynamic learning rate adjustment
- **DriftDetector**: Statistical drift detection (KS-test, ADWIN, DRIFTS)

#### Task-Specific Learning (`modules/task_learning/`)
- **RiskPredictor**: Gradient Boosting classifier for vulnerability risk
- **TestSelectionOptimizer**: Prioritizes tests by risk reduction vs resource cost
- **ResourceAllocator**: Allocates computational resources efficiently

#### Evaluation (`modules/evaluation/`)
- **PerformanceMonitor**: Tracks accuracy, precision, recall, F1, AUC-ROC

#### Orchestration (`modules/orchestration/`)
- **TestOrchestrator**: Coordinates end-to-end security testing workflow

### Database Schema

PostgreSQL database with 7 main tables:
- `test_results` - Normalized security test findings
- `threat_intelligence` - CVE and threat data
- `environment_snapshots` - Environmental state tracking
- `learning_history` - Model updates and drift events
- `feedback_samples` - Feedback with sources and weights
- `model_performance` - Performance metrics over time
- `test_execution_log` - Test execution records

## Installation

### Prerequisites
- Python 3.8+
- PostgreSQL 12+
- Redis (optional, for caching)

### Setup

1. **Clone repository**
```bash
git clone <repository>
cd threat_learning_system
```

2. **Create virtual environment**
```bash
python -m venv venv
source venv/bin/activate  # On Windows: venv\Scripts\activate
```

3. **Install dependencies**
```bash
pip install -r requirements.txt
```

4. **Configure environment**
```bash
cp .env.example .env
# Edit .env with your PostgreSQL credentials
```

5. **Initialize database**
```bash
python -c "from config.database import get_db_manager; db = get_db_manager(); db.connect(); db.initialize_schema()"
```

6. **Create logs directory**
```bash
mkdir -p logs
```

## Usage

### Running the Main System

```bash
python main.py
```

This will:
1. Initialize all modules
2. Run a sample security assessment
3. Generate comprehensive report with:
   - Environment analysis
   - Threat intelligence
   - Drift detection
   - Risk predictions
   - Test prioritization
   - Feedback fusion with adaptive weights

### Running the REST API Server

```bash
python modules/api/endpoints.py
```

API will be available at `http://localhost:5000`

### API Endpoints

#### Health Check
```bash
GET /health
```

#### Run Security Assessment
```bash
POST /api/v1/assessment
Content-Type: application/json

{
  "target": "https://example.com",
  "config": {
    "max_duration": 8,
    "max_concurrent_tests": 3,
    "test_intensity": "high"
  }
}
```

#### Get Assessment History
```bash
GET /api/v1/assessment/<target>
```

#### Get Feedback Weights
```bash
GET /api/v1/weights
```

#### Update Feedback Weights
```bash
POST /api/v1/weights
Content-Type: application/json

{
  "feedback_batch": [...],
  "outcome_quality": 0.85
}
```

#### Get Drift Status
```bash
GET /api/v1/drift
```

#### Predict Risk
```bash
GET /api/v1/risk/<target>?critical=2&high=5&medium=10&outdated_libs=3&recent_cves=1
```

#### Get Performance Metrics
```bash
GET /api/v1/metrics
```

#### Generate Report
```bash
POST /api/v1/report
Content-Type: application/json

{
  "results": { ... }
}
```

## Key Algorithms

### 1. Adaptive Feedback Weighting Algorithm

Uses Random Forest to learn feature importance:
```
Input: Feedback batch, Outcome quality
1. Extract features from each feedback sample
2. Scale features using StandardScaler
3. Train RandomForest to predict outcome quality
4. Extract feature importances
5. Smooth weight updates (70% retain, 30% new)
Output: Updated weights for each feedback source
```

### 2. Context-Aware Learning Rate Adaptation

Drift-based adaptation:
```
Input: Environment drift score (0-1)
1. Compute drift using KS-test
2. If drift > 0.7: learning_rate = MAX_LR (0.1)
3. If 0.4 < drift ≤ 0.7: learning_rate = 0.05
4. If drift ≤ 0.4: learning_rate = MIN_LR (0.001)
5. Smooth update: LR_new = 0.7 * LR_old + 0.3 * LR_computed
Output: Adjusted learning rate for model training
```

### 3. Drift Detection Methods

#### Kolmogorov-Smirnov Test
- Compares distributions of current vs historical data
- Higher KS statistic = more drift

#### ADWIN (Adaptive Windowing)
- Maintains sliding window of streaming data
- Detects abrupt changes in mean
- Useful for online learning

#### DRIFTS
- Variance-based drift detection
- Simpler than ADWIN
- Good for stable environments

## Configuration

### Key Settings (config/settings.py)

```python
LEARNING_CONFIG = {
    'initial_learning_rate': 0.01,
    'max_learning_rate': 0.1,
    'min_learning_rate': 0.001,
    'drift_threshold_high': 0.7,
    'drift_threshold_moderate': 0.4,
    'batch_size': 32,
}

DEFAULT_FEEDBACK_WEIGHTS = {
    'test_results': {'weight': 0.25, 'confidence': 0.5},
    'threat_intel': {'weight': 0.25, 'confidence': 0.5},
    'remediation': {'weight': 0.25, 'confidence': 0.5},
    'environment': {'weight': 0.25, 'confidence': 0.5},
}
```

## Workflow

### Single Assessment Cycle

1. **Environment Analysis** - Scan technology stack, detect changes
2. **Threat Collection** - Fetch trending attacks, CVEs
3. **Drift Detection** - Quantify environment changes
4. **Learning Adaptation** - Adjust learning rate based on drift
5. **Test Execution** - Run prioritized security tests
6. **Risk Prediction** - Predict vulnerability risk
7. **Test Prioritization** - Rank tests by ROI
8. **Feedback Fusion** - Combine feedback sources with learned weights

### Continuous Learning Loop

```
Repeat periodically:
  ├─ Collect new feedback
  ├─ Update adaptive weights
  ├─ Detect drift
  ├─ Adapt learning rate
  ├─ Retrain models if needed
  └─ Evaluate performance
```

## Performance Metrics

Tracks:
- **Accuracy** - Correct predictions / total predictions
- **Precision** - True positives / (true positives + false positives)
- **Recall** - True positives / (true positives + false negatives)
- **F1-Score** - Harmonic mean of precision and recall
- **AUC-ROC** - Area under receiver operating characteristic curve

## Deployment

### Docker (Optional)

```dockerfile
FROM python:3.9
WORKDIR /app
COPY requirements.txt .
RUN pip install -r requirements.txt
COPY . .
CMD ["python", "main.py"]
```

### Production Checklist

- [ ] Configure PostgreSQL with proper credentials
- [ ] Set up SSL for API endpoints
- [ ] Configure logging to external service
- [ ] Set up monitoring and alerting
- [ ] Configure database backups
- [ ] Test failover mechanisms
- [ ] Implement rate limiting
- [ ] Set up audit logging

## Extending the System

### Adding New Feedback Sources

1. Create collector in `modules/data_collection/`
2. Add to `DEFAULT_FEEDBACK_WEIGHTS`
3. Include in feedback fusion

### Adding New Tests

1. Implement test in orchestrator
2. Define resource requirements
3. Map to threat types
4. Add to test pool

### Custom Drift Detection

```python
class CustomDriftDetector(DriftDetector):
    def _custom_method(self, current_state):
        # Your implementation
        return drift_score
```

## Troubleshooting

### Database Connection Error
```
Check PostgreSQL is running and credentials in .env are correct
```

### Module Import Error
```
Ensure all files are in correct directories and __init__.py files exist
```

### Performance Issues
```
Check database indexes, query performance, resource allocation
```

## Citation

If you use this system in your research, please cite:

```bibtex
@article{threatlearning2024,
  title={Continuous Learning in Cybersecurity Validation: Toward Self-Improving Offensive Security Systems},
  author={Your Name},
  journal={IEEE Transactions on Dependable and Secure Computing},
  year={2024}
}
```

## License

MIT License

## Support

For issues and questions:
1. Check documentation
2. Review logs
3. Open GitHub issue with:
   - Error message
   - Steps to reproduce
   - System configuration

## Future Roadmap

- [ ] Support for federated learning across organizations
- [ ] Integration with popular PTaaS platforms (Synack, Intigriti)
- [ ] Advanced explainability (LIME, SHAP)
- [ ] Real-time threat intelligence integration
- [ ] Automated remediation suggestions
- [ ] Dashboard UI
- [ ] Multi-tenant support
- [ ] GPU acceleration for large-scale assessments
