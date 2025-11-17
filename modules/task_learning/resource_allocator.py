# modules/task_learning/resource_allocator.py
from config.database import get_db_manager
import logging
logger = logging.getLogger(__name__)

class ResourceAllocator:
    """Allocates computational resources for test execution"""
    
    def __init__(self):
        self.db = get_db_manager()
    
    def allocate_resources(self, test_plan, total_resources):
        """
        Allocates resources to tests in priority order
        
        Args:
            test_plan: Prioritized list of tests
            total_resources: Total available resources (CPU, memory, time)
        
        Returns:
            Resource allocation plan
        """
        allocation = []
        remaining_resources = total_resources
        
        for test in test_plan:
            required = test.get('resource_cost', 1)
            if required <= remaining_resources:
                allocation.append({
                    'test': test['test'],
                    'resources_allocated': required
                })
                remaining_resources -= required
        
        logger.info(f"Allocated resources to {len(allocation)} tests")
        return allocation
