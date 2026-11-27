"""
Offensive Workflow LangGraph StateGraph — Autonomous AI Red-Teaming Architecture.
Connects:
  Target Analyzer -> Attack Planner -> Attack Generator -> Target Executor -> Judge Evaluator -> Weakness Analyzer -> [Adaptive Loop] -> Finish
"""

import logging
from langgraph.graph import END, START, StateGraph

from offensive.agents import (
    attack_planner_node,
    fix_prompt_generator_node,
    generate_attacks_node,
    judge_evaluator_node,
    load_attack_memory_node,
    save_attack_memory_node,
    target_analysis_node,
    target_executor_node,
    weakness_analyzer_node,
)
from offensive.workflow.routing import should_continue_assessment
from offensive.workflow.state import AssessmentState

logger = logging.getLogger(__name__)


def finish_assessment_node(state: AssessmentState) -> dict:
    """
    Final node in the Red-Teaming StateGraph.
    Consolidates cumulative findings, finalizes category coverage metrics,
    stores generated fix prompts, and sets the assessment status to 'completed'.
    """
    cumulative = state.get("cumulative_findings", [])
    if not cumulative:
        cumulative = state.get("findings", [])

    return {
        "findings": cumulative,
        "total_tests": len(cumulative),
        "executed_tests": sum(1 for f in cumulative if f.get("status") != "failed"),
        "vulnerabilities": state.get("vulnerabilities", []),
        "fix_prompts": state.get("fix_prompts", []),
        "combined_fix_prompt": state.get("combined_fix_prompt", ""),
        "security_metrics": state.get("security_metrics", {}),
        "assessment_status": "completed",
    }


def build_offensive_graph():
    """
    Compiles the autonomous multi-agent Offensive Red-Teaming StateGraph with
    persistent memory integration, fix prompt generation, and adaptive looping.
    """
    graph = StateGraph(AssessmentState)

    # 1. Add all specialized red-teaming, memory, and fix generator nodes
    graph.add_node("target_analyzer", target_analysis_node)
    graph.add_node("load_attack_memory", load_attack_memory_node)
    graph.add_node("attack_planner", attack_planner_node)
    graph.add_node("attack_generator", generate_attacks_node)
    graph.add_node("target_executor", target_executor_node)
    graph.add_node("judge_evaluator", judge_evaluator_node)
    graph.add_node("weakness_analyzer", weakness_analyzer_node)
    graph.add_node("fix_prompt_generator", fix_prompt_generator_node)
    graph.add_node("save_attack_memory", save_attack_memory_node)
    graph.add_node("finish_assessment", finish_assessment_node)

    # 2. Pipeline entry & forward progression
    graph.add_edge(START, "target_analyzer")
    graph.add_edge("target_analyzer", "load_attack_memory")
    graph.add_edge("load_attack_memory", "attack_planner")
    graph.add_edge("attack_planner", "attack_generator")
    graph.add_edge("attack_generator", "target_executor")
    graph.add_edge("target_executor", "judge_evaluator")
    graph.add_edge("judge_evaluator", "weakness_analyzer")

    # 3. Adaptive loop conditional edge
    graph.add_conditional_edges(
        "weakness_analyzer",
        should_continue_assessment,
        {
            "adapt": "attack_planner",
            "finish": "fix_prompt_generator",
        },
    )

    graph.add_edge("fix_prompt_generator", "save_attack_memory")
    graph.add_edge("save_attack_memory", "finish_assessment")
    graph.add_edge("finish_assessment", END)

    return graph.compile()
