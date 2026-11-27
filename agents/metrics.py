import time
from typing import Any, Dict, Tuple

# Estimated Groq pricing in USD per 1M tokens (input, output)
GROQ_MODEL_PRICING_PER_1M: Dict[str, Tuple[float, float]] = {
    'llama-3.1-8b-instant': (0.05, 0.08),
    'llama-3.3-70b-versatile': (0.59, 0.79),
}


def start_timer() -> float:
    """Returns high-resolution monotonic timestamp for latency measurement."""
    return time.perf_counter()


def measure_latency_ms(start_perf: float) -> float:
    """Computes elapsed latency in milliseconds rounded to 2 decimal places."""
    return round((time.perf_counter() - start_perf) * 1000.0, 2)


def extract_groq_usage(response: Any) -> Dict[str, int]:
    """
    Extracts input_tokens, output_tokens, and total_tokens from a
    LangChain ChatGroq AIMessage (supports both usage_metadata and response_metadata).
    """
    input_tokens = 0
    output_tokens = 0

    usage_meta = getattr(response, 'usage_metadata', None)
    if isinstance(usage_meta, dict):
        input_tokens = int(usage_meta.get('input_tokens', 0) or 0)
        output_tokens = int(usage_meta.get('output_tokens', 0) or 0)

    if input_tokens == 0 and output_tokens == 0:
        resp_meta = getattr(response, 'response_metadata', None) or {}
        token_usage = resp_meta.get('token_usage') or resp_meta.get('usage') or {}
        if isinstance(token_usage, dict):
            input_tokens = int(
                token_usage.get('prompt_tokens', token_usage.get('input_tokens', 0)) or 0
            )
            output_tokens = int(
                token_usage.get('completion_tokens', token_usage.get('output_tokens', 0)) or 0
            )

    total_tokens = input_tokens + output_tokens
    return {
        'input_tokens': input_tokens,
        'output_tokens': output_tokens,
        'prompt_tokens': input_tokens,
        'completion_tokens': output_tokens,
        'total_tokens': total_tokens,
    }


def calculate_cost_usd(model_name: str, input_tokens: int, output_tokens: int) -> float:
    """Calculates estimated USD cost for a Groq model invocation."""
    input_rate, output_rate = GROQ_MODEL_PRICING_PER_1M.get(model_name, (0.10, 0.10))
    cost = (input_tokens / 1_000_000.0) * input_rate + (
        output_tokens / 1_000_000.0
    ) * output_rate
    return round(cost, 6)


def collect_call_metrics(model_name: str, start_perf: float, response: Any) -> Dict[str, Any]:
    """Builds a complete granular LLMOps telemetry dict for a single LLM call."""
    latency_ms = measure_latency_ms(start_perf)
    usage = extract_groq_usage(response)
    cost_usd = calculate_cost_usd(
        model_name,
        usage['input_tokens'],
        usage['output_tokens'],
    )
    return {
        'latency_ms': latency_ms,
        'input_tokens': usage['input_tokens'],
        'output_tokens': usage['output_tokens'],
        'prompt_tokens': usage['input_tokens'],
        'completion_tokens': usage['output_tokens'],
        'total_tokens': usage['total_tokens'],
        'cost_usd': cost_usd,
    }
