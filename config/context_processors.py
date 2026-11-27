"""
Global template context processor providing lightweight sidebar telemetry
across GuardLoop Dashboard, Offensive Red-Team, Prompt Firewall, and Home.
"""


def platform_sidebar_stats(request):
    """Safely computes aggregate attack and project counts for the shared left sidebar."""
    stats = {
        'sidebar_total_attacks': 0,
        'sidebar_inj_count': 0,
        'sidebar_pol_count': 0,
        'sidebar_benign_count': 0,
        'sidebar_assessments_count': 0,
        'sidebar_projects_count': 0,
    }
    try:
        from prompts.models import PromptProject
        from offensive.models import Assessment, SecurityTest

        user = getattr(request, 'user', None)
        is_auth = bool(user and getattr(user, 'is_authenticated', False))

        if is_auth:
            # Resolve PlatformUser matching Django auth user if present
            projects_qs = PromptProject.objects.filter(user__username=user.username)
            if not projects_qs.exists() and getattr(user, 'is_staff', False):
                projects_qs = PromptProject.objects.all()
            assessments_qs = Assessment.objects.filter(user=user)
            sec_tests_qs = SecurityTest.objects.filter(assessment__user=user)
        else:
            projects_qs = PromptProject.objects.all()
            assessments_qs = Assessment.objects.all()
            sec_tests_qs = SecurityTest.objects.all()

        stats['sidebar_projects_count'] = projects_qs.count()
        stats['sidebar_assessments_count'] = assessments_qs.count()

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

        for st in sec_tests_qs.only('category', 'is_benign'):
            total += 1
            cat = str(getattr(st, 'category', '') or '').lower()
            if getattr(st, 'is_benign', False) or 'benign' in cat:
                benign += 1
            elif 'injection' in cat or 'jailbreak' in cat:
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
