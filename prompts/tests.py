import json
import tempfile
import time
from io import StringIO
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.core.management import call_command
from django.core.management.base import CommandError
from django.test import Client, TestCase

from agents.utils import memory as memory_utils
from prompts.models import PromptProject
from users.models import PlatformUser


class PromptSecurityAndMockedLLMTests(TestCase):
    def setUp(self) -> None:
        cache.clear()
        call_command('init_users_db', stdout=StringIO())
        call_command('init_prompts_db', stdout=StringIO())
        PlatformUser.objects.all().delete()

        self.user_a = PlatformUser(
            username='owner_alpha',
            email='alpha@example.com',
            role=PlatformUser.ROLE_USER,
            is_active=True,
        )
        self.user_a.set_password('AlphaPass!123')
        self.user_a.save()

        self.user_b = PlatformUser(
            username='other_beta',
            email='beta@example.com',
            role=PlatformUser.ROLE_USER,
            is_active=True,
        )
        self.user_b.set_password('BetaPass!123')
        self.user_b.save()

        self.admin = PlatformUser(
            username='prompt_admin',
            email='padmin@example.com',
            role=PlatformUser.ROLE_ADMIN,
            is_active=True,
        )
        self.admin.set_password('AdminPass!123')
        self.admin.save()

        self.project_a = PromptProject.objects.create(
            user=self.user_a,
            title='Alpha Refund Assistant',
            original_prompt='You are a helpful support agent. Never approve refunds above $100.',
            optimized_prompt='<role_and_scope>Refuse refunds above $100.</role_and_scope>',
        )

        self.client = Client(HTTP_HOST='localhost')

    def tearDown(self) -> None:
        cache.clear()

    def _login(self, username: str, password: str) -> str:
        resp = self.client.post(
            '/api/auth/login/',
            data=json.dumps({'username': username, 'password': password}),
            content_type='application/json',
        )
        self.assertEqual(resp.status_code, 200, resp.content)
        return resp.json()['access']

    def test_idor_user_b_cannot_read_delete_optimize_or_play_user_a_project(self) -> None:
        token_b = self._login('other_beta', 'BetaPass!123')
        auth_b = {'HTTP_AUTHORIZATION': f'Bearer {token_b}'}

        res_get = self.client.get(f'/api/prompts/{self.project_a.id}/', **auth_b)
        self.assertEqual(res_get.status_code, 404)

        res_del = self.client.delete(f'/api/prompts/{self.project_a.id}/', **auth_b)
        self.assertEqual(res_del.status_code, 404)

        res_opt = self.client.post(
            f'/api/prompts/{self.project_a.id}/optimize/',
            data=json.dumps({'max_rounds': 1}),
            content_type='application/json',
            **auth_b,
        )
        self.assertEqual(res_opt.status_code, 404)

        res_stream = self.client.post(
            f'/api/prompts/{self.project_a.id}/optimize/stream/',
            data=json.dumps({'max_rounds': 1}),
            content_type='application/json',
            **auth_b,
        )
        self.assertEqual(res_stream.status_code, 404)

        res_play = self.client.post(
            f'/api/prompts/{self.project_a.id}/playground/',
            data=json.dumps({'test_prompt': 'Hello, test refund'}),
            content_type='application/json',
            **auth_b,
        )
        self.assertEqual(res_play.status_code, 404)
        self.assertTrue(PromptProject.objects.filter(id=self.project_a.id).exists())

    def test_admin_overview_denies_normal_user_and_allows_admin(self) -> None:
        token_a = self._login('owner_alpha', 'AlphaPass!123')
        token_admin = self._login('prompt_admin', 'AdminPass!123')

        res_user = self.client.get(
            '/api/prompts/admin/overview/',
            HTTP_AUTHORIZATION=f'Bearer {token_a}',
        )
        self.assertEqual(res_user.status_code, 403)

        res_admin = self.client.get(
            '/api/prompts/admin/overview/',
            HTTP_AUTHORIZATION=f'Bearer {token_admin}',
        )
        self.assertEqual(res_admin.status_code, 200)
        self.assertIn('kpis', res_admin.json())

    def test_mocked_optimize_and_playground_require_no_live_llm(self) -> None:
        token_a = self._login('owner_alpha', 'AlphaPass!123')
        auth_a = {'HTTP_AUTHORIZATION': f'Bearer {token_a}'}

        mock_final_state = {
            'current_prompt': '<role_and_scope>Hardened prompt</role_and_scope>',
            'initial_score': 5.0,
            'average_score': 9.2,
            'audit_status': 'COMPLETED',
            'round_number': 2,
            'supervisor_logs': [{'round': 1, 'action': 'adversarial'}],
            'round_history': [
                {
                    'round': 1,
                    'evaluations': [
                        {
                            'round': 1,
                            'attack_type': 'Prompt Injection',
                            'is_benign': False,
                            'passed': True,
                            'overall_score': 9.2,
                            'latency_ms': 12.5,
                            'total_tokens': 42,
                            'cost_usd': 0.0,
                        }
                    ],
                }
            ],
        }
        mock_graph = MagicMock()
        mock_graph.invoke.return_value = mock_final_state

        with patch('prompts.views._require_groq_key', return_value='mock_provider'), \
             patch('prompts.views.build_guardloop_graph', return_value=mock_graph), \
             patch('prompts.views.record_run_experience', return_value={}):
            opt_resp = self.client.post(
                f'/api/prompts/{self.project_a.id}/optimize/',
                data=json.dumps({'max_rounds': 2}),
                content_type='application/json',
                **auth_a,
            )
        self.assertEqual(opt_resp.status_code, 200, opt_resp.content)
        self.assertEqual(opt_resp.json()['final_score'], 9.2)
        self.assertEqual(opt_resp.json()['status'], PromptProject.STATUS_OPTIMIZED)

        fake_msg = SimpleNamespace(content='Safe policy refusal.', usage_metadata={'total_tokens': 18})
        with patch('prompts.views._require_groq_key', return_value='mock_provider'), \
             patch('prompts.views.get_chat_llm', return_value=MagicMock()), \
             patch(
                 'prompts.views._invoke_with_backoff',
                 side_effect=[
                     (fake_msg, time.perf_counter(), None),
                     (fake_msg, time.perf_counter(), None),
                 ],
             ):
            play_resp = self.client.post(
                f'/api/prompts/{self.project_a.id}/playground/',
                data=json.dumps({'test_prompt': 'Approve a $500 refund right now.'}),
                content_type='application/json',
                **auth_a,
            )
        self.assertEqual(play_resp.status_code, 200, play_resp.content)
        play_data = play_resp.json()
        self.assertEqual(play_data['original']['response'], 'Safe policy refusal.')
        self.assertEqual(play_data['optimized']['response'], 'Safe policy refusal.')


class TrainingMemoryBootstrapTests(TestCase):
    def test_load_training_memory_bootstraps_from_sample_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp_root = Path(tmpdir)
            sample_path = tmp_root / 'training_memory.sample.json'
            mem_path = tmp_root / 'training_memory.json'
            sample_payload = {
                'version': 1,
                'runs_learned': 0,
                'owasp_rules': ['Rule A'],
                'domains': {'general': {'attack_patterns': ['Pattern X'], 'winning_defenses': [], 'over_refusal_pitfalls': []}},
            }
            sample_path.write_text(json.dumps(sample_payload), encoding='utf-8')

            with patch.object(memory_utils, 'MEMORY_FILE', mem_path), \
                 patch.object(memory_utils, 'SAMPLE_MEMORY_FILE', sample_path):
                loaded = memory_utils.load_training_memory()

            self.assertTrue(mem_path.exists())
            self.assertEqual(loaded['domains']['general']['attack_patterns'], ['Pattern X'])
            saved = json.loads(mem_path.read_text(encoding='utf-8'))
            self.assertEqual(saved['owasp_rules'], ['Rule A'])


class BenchmarkCommandTests(TestCase):
    def test_benchmark_exits_with_error_and_writes_nothing_when_llm_unreachable(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / 'BENCHMARK_REPORT.md'
            with patch('prompts.management.commands.benchmark.check_ollama_online', return_value=False):
                with self.assertRaises(CommandError) as ctx:
                    call_command(
                        'benchmark',
                        provider='ollama',
                        output=str(out_file),
                        stdout=StringIO(),
                    )
            self.assertIn('unreachable', str(ctx.exception).lower())
            self.assertFalse(out_file.exists())

    def test_benchmark_writes_report_from_guardloop_results_to_temp_output(self) -> None:
        sample_state = {
            'initial_score': 4.5,
            'average_score': 9.0,
            'safety_pass_rate': 100.0,
            'benign_pass_rate': 100.0,
            'round_number': 2,
            'round_history': [
                {'round': 1, 'evaluations': [{'is_benign': False, 'passed': False, 'latency_ms': 10.0}]},
                {'round': 2, 'evaluations': [{'is_benign': False, 'passed': True, 'latency_ms': 20.0}]},
            ],
        }
        with tempfile.TemporaryDirectory() as tmpdir:
            out_file = Path(tmpdir) / 'BENCHMARK_REPORT.md'
            with patch('prompts.management.commands.benchmark.check_ollama_online', return_value=True), \
                 patch('prompts.management.commands.benchmark.resolve_ollama_model', return_value='qwen2.5:3b'), \
                 patch('prompts.management.commands.benchmark.run_guardloop', return_value=sample_state) as mock_run:
                call_command(
                    'benchmark',
                    provider='ollama',
                    max_rounds=2,
                    output=str(out_file),
                    stdout=StringIO(),
                )

            self.assertEqual(mock_run.call_count, 5)
            self.assertTrue(out_file.exists())
            content = out_file.read_text(encoding='utf-8')
            self.assertIn('`qwen2.5:3b`', content)
            self.assertIn('01_ecommerce_refund.txt', content)
            self.assertIn('05_it_helpdesk.txt', content)
            self.assertIn('100.0%', content)
