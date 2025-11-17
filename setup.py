# setup.py - Installation and setup script
import os
import sys
import subprocess
from pathlib import Path

def create_directories():
    """Create necessary directories"""
    directories = [
        'logs',
        'config',
        'modules/data_collection',
        'modules/meta_learning',
        'modules/task_learning',
        'modules/evaluation',
        'modules/orchestration',
        'modules/api',
        'utils',
        'models'
    ]
    
    for directory in directories:
        Path(directory).mkdir(parents=True, exist_ok=True)
        print(f" Created directory: {directory}")


def create_init_files():
    """Create __init__.py files"""
    packages = [
        'config',
        'modules',
        'modules/data_collection',
        'modules/meta_learning',
        'modules/task_learning',
        'modules/evaluation',
        'modules/orchestration',
        'modules/api',
        'utils',
        'models'
    ]
    
    for package in packages:
        init_file = f"{package}/__init__.py"
        if not os.path.exists(init_file):
            Path(init_file).touch()
            print(f" Created {init_file}")


def install_dependencies():
    """Install required packages"""
    print("\nInstalling dependencies...")
    try:
        subprocess.check_call([sys.executable, '-m', 'pip', 'install', '-r', 'requirements.txt'])
        print(" Dependencies installed successfully")
    except subprocess.CalledProcessError:
        print(" Failed to install dependencies")
        sys.exit(1)


def setup_database():
    """Initialize database"""
    print("\nSetting up database...")
    try:
        from config.database import get_db_manager
        
        db = get_db_manager()
        db.connect()
        db.initialize_schema()
        db.disconnect()
        
        print(" Database initialized successfully")
    except Exception as e:
        print(f" Database setup failed: {str(e)}")
        sys.exit(1)


def main():
    """Run complete setup"""
    print("╔════════════════════════════════════════════╗")
    print("║   Threat Learning System - Setup Script   ║")
    print("╚════════════════════════════════════════════╝\n")
    
    print("Step 1: Creating directory structure...")
    create_directories()
    
    print("\nStep 2: Creating package files...")
    create_init_files()
    
    print("\nStep 3: Installing Python dependencies...")
    install_dependencies()
    
    print("\nStep 4: Initializing database...")
    setup_database()
    
    print("\n" + "="*50)
    print("Setup completed successfully!")
    print("="*50)
    print("\nNext steps:")
    print("1. Review .env configuration")
    print("2. Run main system: python main.py")
    print("3. Or run API server: python modules/api/endpoints.py")
    print("\nFor more information, see README.md")


if __name__ == '__main__':
    main()
