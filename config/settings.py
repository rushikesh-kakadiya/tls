# config/settings.py
import os
from dotenv import load_dotenv

load_dotenv()

# Database Configuration
DATABASE_CONFIG = {
    'host': os.getenv('DB_HOST', 'localhost'),
    'port': os.getenv('DB_PORT', 5432),
    'database': os.getenv('DB_NAME', 'threat_learning'),
    'user': os.getenv('DB_USER', 'postgres'),
    'password': os.getenv('DB_PASSWORD', 'password'),
}

# Redis Configuration
REDIS_CONFIG = {
    'host': os.getenv('REDIS_HOST', 'localhost'),
    'port': int(os.getenv('REDIS_PORT', 6379)),
    'db': int(os.getenv('REDIS_DB', 0)),
}

# API Configuration
API_CONFIG = {
    'host': os.getenv('API_HOST', '0.0.0.0'),
    'port': int(os.getenv('API_PORT', 5000)),
    'debug': os.getenv('DEBUG', False),
}

# Learning Configuration
LEARNING_CONFIG = {
    'initial_learning_rate': float(os.getenv('INITIAL_LR', 0.01)),
    'max_learning_rate': float(os.getenv('MAX_LR', 0.1)),
    'min_learning_rate': float(os.getenv('MIN_LR', 0.001)),
    'drift_threshold_high': float(os.getenv('DRIFT_HIGH', 0.7)),
    'drift_threshold_moderate': float(os.getenv('DRIFT_MODERATE', 0.4)),
    'batch_size': int(os.getenv('BATCH_SIZE', 32)),
}

# Feedback Weights Configuration
DEFAULT_FEEDBACK_WEIGHTS = {
    'test_results': {'weight': 0.25, 'confidence': 0.5},
    'threat_intel': {'weight': 0.25, 'confidence': 0.5},
    'remediation': {'weight': 0.25, 'confidence': 0.5},
    'environment': {'weight': 0.25, 'confidence': 0.5},
}

# Logging Configuration
LOGGING_CONFIG = {
    'log_level': os.getenv('LOG_LEVEL', 'INFO'),
    'log_file': os.getenv('LOG_FILE', 'logs/system.log'),
}
