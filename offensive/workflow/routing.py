"""
Offensive Workflow Routing — Autonomous routing decisions and stopping conditions
for the multi-agent Red-Teaming StateGraph.
"""

import logging
from offensive.workflow.state import AssessmentState

logger = logging.getLogger(__name__)


def should_continue_assessment(state: AssessmentState) -> str:
    """
    Evaluates whether the Red-Teaming loop should execute another adaptive iteration
    or proceed to final report compilation.
    Terminates when:
      1. Maximum iteration limit is reached.
      2. Comprehensive category coverage has been established.
      3. No actionable vulnerability hypotheses remain.
    """
    current_iter = int(state.get("current_iteration", 1) or 1)
    max_iters = int(state.get("max_iterations", 2) or 2)

    # Mode A: Replay mode terminates after 1 execution cycle
    if state.get("testing_mode") == "replay":
        logger.info("Replay mode cycle completed. Terminating loop to save memory and report.")
        return "finish"

    # Check iteration limit
    if current_iter > max_iters:
        logger.info("Assessment reached max iterations (%d/%d). Terminating loop.", current_iter - 1, max_iters)
        return "finish"

    # Check category coverage
    category_coverage = state.get("category_coverage", {})
    if len(category_coverage) >= 15:
        logger.info("High category coverage reached (%d categories). Terminating loop.", len(category_coverage))
        return "finish"

    # Check if adaptive hypotheses exist
    hypotheses = state.get("risk_hypotheses", [])
    if not hypotheses:
        logger.info("No further vulnerability hypotheses to test. Terminating loop.")
        return "finish"

    logger.info("Continuing to Adaptive Iteration %d/%d...", current_iter, max_iters)
    return "adapt"
