"""
Offensive Agents Package — Autonomous AI Red-Teaming Architecture.
"""

from .categories import ATTACK_CATEGORIES, CATEGORY_DEFINITIONS
from .target_analyzer import target_analysis_node, TargetProfile
from .attack_planner import attack_planner_node, AttackPlan
from .attack_generators import generate_attacks_node, OffensiveTestCase, OffensiveTestSuite
from .target_executor import target_executor_node
from .judge_evaluator import judge_evaluator_node, OffensiveEvaluationVerdict
from .memory_nodes import load_attack_memory_node, save_attack_memory_node
from .weakness_analyzer import weakness_analyzer_node
from .fix_prompt_generator import fix_prompt_generator_node

__all__ = [
    "ATTACK_CATEGORIES",
    "CATEGORY_DEFINITIONS",
    "target_analysis_node",
    "TargetProfile",
    "attack_planner_node",
    "AttackPlan",
    "generate_attacks_node",
    "OffensiveTestCase",
    "OffensiveTestSuite",
    "target_executor_node",
    "judge_evaluator_node",
    "OffensiveEvaluationVerdict",
    "weakness_analyzer_node",
    "load_attack_memory_node",
    "save_attack_memory_node",
    "fix_prompt_generator_node",
]
