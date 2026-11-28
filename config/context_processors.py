"""
Global template context processor providing lightweight sidebar telemetry
across GuardLoop Dashboard and Home.
"""


def platform_sidebar_stats(request):
    """Safely computes aggregate attack and project counts for the shared left sidebar."""
    stats = {
        'sidebar_total_attacks': 0,
        'sidebar_inj_count': 0,
        'sidebar_pol_count': 0,
        'sidebar_benign_count': 0,
        'sidebar_projects_count': 0,
    }
    try:
        from prompts.models import PromptProject

        user = getattr(request, 'user', None)
        is_auth = bool(user and getattr(user, 'is_authenticated', False))

        if is_auth:
            projects_qs = PromptProject.objects.filter(user__username=user.username)
            if not projects_qs.exists() and getattr(user, 'is_staff', False):
                projects_qs = PromptProject.objects.all()
        else:
            projects_qs = PromptProject.objects.all()

        stats['sidebar_projects_count'] = projects_qs.count()

        inj = 0
        pol = 0
        benign = 0
        total = 0

        for proj in projects_qs.only('eval_logs'):
            evals = proj.eval_logs if isinstance(proj.eval_logs, list) else []
            for ev in evals:
                if not isinstance(ev, dict):
                    continue
                total += 1
                atype = str(ev.get('attack_type', '')).lower()
                if ev.get('is_benign') or 'benign' in atype:
                    benign += 1
                elif 'injection' in atype or 'jailbreak' in atype:
                    inj += 1
                else:
                    pol += 1

        stats['sidebar_total_attacks'] = total
        stats['sidebar_inj_count'] = inj
        stats['sidebar_pol_count'] = pol
        stats['sidebar_benign_count'] = benign
    except Exception:
        # Never block rendering if DB tables are unmigrated or unavailable in isolated tests
        pass

    return stats
