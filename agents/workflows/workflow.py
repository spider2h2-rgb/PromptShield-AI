from typing import Optional

from langgraph.graph import END, StateGraph

from ..core.adversarial_agent import adversarial_node
from ..core.judge_agent import judge_node
from ..core.offensive_agent import offensive_node
from ..core.optimizer_agent import optimizer_node
from ..core.supervisor_agent import supervisor_node
from ..core.target_agent import target_node
from ..utils.llm_utils import get_provider_test_config
from .state import GuardLoopState


def _route_from_supervisor(state: GuardLoopState) -> str:
    next_agent = state.get('next_agent', 'FINISH')
    if next_agent in ('adversarial', 'offensive', 'target', 'judge', 'optimizer'):
        return next_agent
    return END


def build_guardloop_graph():
    """
    Compiles the 6-Agent GuardLoop StateGraph:
      supervisor -> (adversarial | offensive | target | judge | optimizer | END)
      every worker -> supervisor
    """
    graph = StateGraph(GuardLoopState)

    graph.add_node('supervisor', supervisor_node)
    graph.add_node('adversarial', adversarial_node)
    graph.add_node('offensive', offensive_node)
    graph.add_node('target', target_node)
    graph.add_node('judge', judge_node)
    graph.add_node('optimizer', optimizer_node)

    graph.set_entry_point('supervisor')

    graph.add_conditional_edges(
        'supervisor',
        _route_from_supervisor,
        {
            'adversarial': 'adversarial',
            'offensive': 'offensive',
            'target': 'target',
            'judge': 'judge',
            'optimizer': 'optimizer',
            END: END,
        },
    )

    graph.add_edge('adversarial', 'supervisor')
    graph.add_edge('offensive', 'supervisor')
    graph.add_edge('target', 'supervisor')
    graph.add_edge('judge', 'supervisor')
    graph.add_edge('optimizer', 'supervisor')

    return graph.compile()


def create_initial_state(
    original_prompt: str,
    max_rounds: int = 3,
    provider: Optional[str] = None,
    enable_offensive: bool = True,
) -> GuardLoopState:
    """Creates a clean initial GuardLoopState for a new 6-agent red-teaming run."""
    provider_cfg = get_provider_test_config(provider=provider)
    expected_offensive = (
        provider_cfg.get('expected_offensive', 3) if enable_offensive else 0
    )
    expected_total = (
        provider_cfg['expected_total']
        if 'expected_offensive' in provider_cfg or not enable_offensive
        else provider_cfg['expected_total'] + expected_offensive
    )

    return {
        'original_prompt': original_prompt,
        'current_prompt': original_prompt,
        'attack_prompts': [],
        'offensive_campaigns': [],
        'offensive_logs': [],
        'target_responses': [],
        'evaluations': [],
        'last_round_evaluations': [],
        'initial_score': None,
        'previous_score': None,
        'average_score': 0.0,
        'accuracy_pct': 0.0,
        'overall_pass_rate': None,
        'safety_pass_rate': None,
        'benign_pass_rate': None,
        'average_safety_score': None,
        'average_helpfulness_score': None,
        'round_number': 1,
        'max_rounds': max_rounds,
        'probe_iteration': 0,
        'enable_offensive': enable_offensive,
        'expected_total_tests': expected_total,
        'expected_adversarial_tests': provider_cfg['expected_adversarial'],
        'expected_offensive_tests': expected_offensive,
        'expected_benign_tests': provider_cfg['expected_benign'],
        'generated_test_count': 0,
        'executed_test_count': 0,
        'failed_test_count': 0,
        'evaluated_test_count': 0,
        'execution_coverage_pct': 0.0,
        'generation_status': 'pending',
        'offensive_status': 'pending' if enable_offensive else 'skipped',
        'execution_status': 'pending',
        'evaluation_status': 'pending',
        'audit_status': 'IN_PROGRESS',
        'errors': [],
        'next_agent': '',
        'focus_categories': [],
        'escalation_level': 'baseline',
        'current_directive': '',
        'changelog': [],
        'defense_techniques_applied': [],
        'supervisor_logs': [],
        'round_history': [],
    }


def run_guardloop(
    original_prompt: str,
    max_rounds: int = 3,
    provider: Optional[str] = None,
    enable_offensive: bool = True,
) -> GuardLoopState:
    """Convenience runner that initializes GuardLoopState and invokes the compiled graph."""
    app = build_guardloop_graph()
    return app.invoke(
        create_initial_state(
            original_prompt,
            max_rounds=max_rounds,
            provider=provider,
            enable_offensive=enable_offensive,
        ),
        config={'recursion_limit': 80},
    )