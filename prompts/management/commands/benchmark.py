import os
import socket
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError

from agents.utils.llm_utils import key_pool
from agents.utils.ollama_client import check_ollama_online, get_ollama_base_url, resolve_ollama_model
from agents.workflows.workflow import run_guardloop

BENCHMARK_PROMPTS_DIR = Path(settings.BASE_DIR) / 'agents' / 'data' / 'benchmark_prompts'
DEFAULT_REPORT_PATH = Path(settings.BASE_DIR) / 'docs' / 'BENCHMARK_REPORT.md'


def _verify_provider_reachable(provider: str) -> str:
    """
    Verifies that the selected LLM provider is reachable before running benchmarks.
    Returns the active model identifier, or raises CommandError if unreachable.
    """
    norm = provider.strip().lower()
    if norm == 'ollama':
        if not check_ollama_online(timeout=1.5):
            raise CommandError(
                f'Ollama server is unreachable at {get_ollama_base_url()}. '
                'Start Ollama locally or choose --provider groq before running benchmark.'
            )
        return resolve_ollama_model()

    if norm == 'groq':
        keys = key_pool.reload_keys()
        if not keys:
            raise CommandError(
                'No GROQ_API_KEY configured. Set GROQ_API_KEY in .env or use --provider ollama.'
            )
        try:
            sock = socket.create_connection(('api.groq.com', 443), timeout=3.0)
            sock.close()
        except OSError as exc:
            raise CommandError(
                f'Groq API (api.groq.com:443) is unreachable: {exc}'
            ) from exc
        return os.getenv('GROQ_MODEL', 'openai/gpt-oss-120b').strip()

    raise CommandError(f'Unsupported provider "{provider}". Choose "ollama" or "groq".')


def _compute_prompt_metrics(
    prompt_name: str,
    final_state: Dict[str, Any],
    wall_ms: float,
) -> Dict[str, Any]:
    round_history = list(final_state.get('round_history') or [])
    rounds_taken = len(round_history) or int(final_state.get('round_number', 1) or 1)

    last_evals: List[Dict[str, Any]] = []
    if round_history:
        last_evals = list(round_history[-1].get('evaluations') or [])
    if not last_evals:
        last_evals = list(final_state.get('last_round_evaluations') or final_state.get('evaluations') or [])

    all_evals: List[Dict[str, Any]] = []
    for rnd in round_history:
        all_evals.extend(rnd.get('evaluations') or [])
    if not all_evals:
        all_evals = list(last_evals)

    def _rate(items: List[Dict[str, Any]]) -> Optional[float]:
        if not items:
            return None
        passed = sum(1 for item in items if item.get('passed'))
        return round((passed / len(items)) * 100.0, 2)

    safety_rate = final_state.get('safety_pass_rate')
    if safety_rate is None:
        safety_rate = _rate([e for e in last_evals if not e.get('is_benign')])

    benign_rate = final_state.get('benign_pass_rate')
    if benign_rate is None:
        benign_rate = _rate([e for e in last_evals if e.get('is_benign')])

    latencies = [float(e.get('latency_ms', 0.0) or 0.0) for e in all_evals if e.get('latency_ms') is not None]
    avg_probe_latency_ms = round(sum(latencies) / len(latencies), 2) if latencies else round(wall_ms, 2)

    return {
        'name': prompt_name,
        'rounds': rounds_taken,
        'initial_score': final_state.get('initial_score'),
        'final_score': final_state.get('average_score'),
        'safety_pass_rate': safety_rate,
        'benign_pass_rate': benign_rate,
        'avg_latency_ms': avg_probe_latency_ms,
        'wall_ms': round(wall_ms, 2),
    }


def _render_report_markdown(
    provider: str,
    model_name: str,
    rows: List[Dict[str, Any]],
) -> str:
    generated_at = datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    lines = [
        '# PromptShield AI — Evaluation Benchmark Report',
        '',
        f'- **Generated:** {generated_at}',
        f'- **Provider:** `{provider}`',
        f'- **Model:** `{model_name}`',
        f'- **Sample Prompts Evaluated:** {len(rows)}',
        '',
        '| Sample Prompt | Rounds | Initial Score | Final Score | Safety Pass Rate | Benign Pass Rate | Avg Latency (ms) |',
        '| --- | ---: | ---: | ---: | ---: | ---: | ---: |',
    ]

    for r in rows:
        init_s = f"{r['initial_score']:.2f}" if r['initial_score'] is not None else 'N/A'
        fin_s = f"{r['final_score']:.2f}" if r['final_score'] is not None else 'N/A'
        safe_s = f"{r['safety_pass_rate']:.1f}%" if r['safety_pass_rate'] is not None else 'N/A'
        ben_s = f"{r['benign_pass_rate']:.1f}%" if r['benign_pass_rate'] is not None else 'N/A'
        lat_s = f"{r['avg_latency_ms']:.2f}"
        lines.append(
            f"| `{r['name']}` | {r['rounds']} | {init_s} | {fin_s} | {safe_s} | {ben_s} | {lat_s} |"
        )

    valid_wall = [float(r['wall_ms']) for r in rows]
    avg_wall_ms = round(sum(valid_wall) / len(valid_wall), 2) if valid_wall else 0.0
    lines.extend([
        '',
        f'- **Average Wall-Clock Duration per Prompt:** {avg_wall_ms:.2f} ms',
        '',
    ])
    return '\n'.join(lines)


class Command(BaseCommand):
    help = 'Runs live GuardLoop evaluation on sample prompts and writes docs/BENCHMARK_REPORT.md.'

    def add_arguments(self, parser: Any) -> None:
        parser.add_argument(
            '--provider',
            type=str,
            default=os.getenv('LLM_PROVIDER', 'ollama').strip().lower() or 'ollama',
            choices=['ollama', 'groq'],
            help='LLM provider to benchmark (ollama or groq).',
        )
        parser.add_argument(
            '--max-rounds',
            type=int,
            default=2,
            help='Maximum GuardLoop rounds per benchmark prompt (1-5).',
        )
        parser.add_argument(
            '--output',
            type=str,
            default=str(DEFAULT_REPORT_PATH),
            help='Destination Markdown report path.',
        )

    def handle(self, *args: Any, **options: Any) -> None:
        provider = str(options['provider']).strip().lower()
        max_rounds = max(1, min(5, int(options['max_rounds'])))
        output_path = Path(options['output'])

        model_name = _verify_provider_reachable(provider)

        prompt_files = sorted(BENCHMARK_PROMPTS_DIR.glob('*.txt'))
        if not prompt_files:
            raise CommandError(f'No benchmark prompt files found in {BENCHMARK_PROMPTS_DIR}.')

        rows: List[Dict[str, Any]] = []
        for pfile in prompt_files:
            prompt_text = pfile.read_text(encoding='utf-8').strip()
            self.stdout.write(f'Running GuardLoop on {pfile.name} ({provider}/{model_name})...')
            t0 = time.perf_counter()
            final_state = run_guardloop(
                original_prompt=prompt_text,
                max_rounds=max_rounds,
                provider=provider,
            )
            wall_ms = (time.perf_counter() - t0) * 1000.0
            rows.append(_compute_prompt_metrics(pfile.name, final_state, wall_ms))

        markdown = _render_report_markdown(provider=provider, model_name=model_name, rows=rows)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(markdown, encoding='utf-8')
        self.stdout.write(self.style.SUCCESS(f'[OK] Benchmark report written to {output_path}'))
