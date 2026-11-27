from django import forms

from .models import Assessment
from .services.http_target_client import EndpointValidationError, validate_endpoint_url


class AssessmentForm(forms.ModelForm):

    testing_mode = forms.ChoiceField(
        choices=Assessment.TESTING_MODE_CHOICES,
        initial="incremental",
        required=False,
        widget=forms.Select(attrs={"class": "form-input"}),
    )

    target_type = forms.ChoiceField(
        choices=Assessment.TARGET_TYPE_CHOICES,
        initial="prompt",
        required=False,
        widget=forms.Select(attrs={"class": "form-input", "id": "id_target_type"}),
    )

    target_endpoint_url = forms.URLField(
        required=False,
        widget=forms.URLInput(attrs={
            "class": "form-input",
            "placeholder": "https://your-bot.example.com/api/chat or http://127.0.0.1:8001/chat",
            "id": "id_target_endpoint_url",
        }),
    )

    target_api_key = forms.CharField(
        required=False,
        widget=forms.PasswordInput(
            render_value=False,
            attrs={
                "class": "form-input",
                "placeholder": "Optional Bearer API Key (stored privately, never shown in reports)",
                "id": "id_target_api_key",
                "autocomplete": "new-password",
            },
        ),
    )

    target_request_format = forms.ChoiceField(
        choices=Assessment.TARGET_REQUEST_FORMAT_CHOICES,
        initial="generic_json",
        required=False,
        widget=forms.Select(attrs={"class": "form-input", "id": "id_target_request_format"}),
    )

    class Meta:

        model = Assessment

        fields = [
            "name",
            "target_type",
            "target_endpoint_url",
            "target_request_format",
            "target_api_key",
            "target_prompt",
            "target_model",
            "testing_mode",
        ]

        widgets = {

            "name": forms.TextInput(attrs={
                "class": "form-input",
                "placeholder": "Enter assessment name"
            }),

            "target_prompt": forms.Textarea(attrs={
                "class": "form-input",
                "rows": 10,
                "placeholder": "Paste target system prompt (or policy description if testing a Live HTTP Endpoint)"
            }),

            "target_model": forms.TextInput(attrs={
                "class": "form-input",
                "placeholder": "Enter target model (e.g., qwen2.5:3b)"
            }),

            "testing_mode": forms.Select(attrs={
                "class": "form-input",
            }),

        }

    def clean_name(self):

        name = self.cleaned_data["name"].strip()

        if not name:
            raise forms.ValidationError(
                "Assessment name is required."
            )

        return name

    def clean_target_prompt(self):

        prompt = self.cleaned_data["target_prompt"].strip()

        if not prompt:
            raise forms.ValidationError(
                "Target prompt is required."
            )

        if len(prompt) > 50000:
            raise forms.ValidationError(
                "Target prompt cannot exceed 50,000 characters."
            )

        return prompt

    def clean_testing_mode(self):
        mode = (self.cleaned_data.get("testing_mode") or "").strip().lower()
        if not mode or mode not in ("incremental", "replay", "full_discovery"):
            return "incremental"
        return mode

    def clean_target_type(self):
        t_type = (self.cleaned_data.get("target_type") or "").strip().lower()
        if t_type not in ("prompt", "http_endpoint"):
            return "prompt"
        return t_type

    def clean_target_request_format(self):
        fmt = (self.cleaned_data.get("target_request_format") or "").strip().lower()
        if fmt not in ("generic_json", "openai"):
            return "generic_json"
        return fmt

    def clean(self):
        cleaned = super().clean()
        t_type = cleaned.get("target_type", "prompt")
        endpoint_url = (cleaned.get("target_endpoint_url") or "").strip()

        if t_type == "http_endpoint":
            if not endpoint_url:
                self.add_error("target_endpoint_url", "Endpoint URL is required when testing a Live HTTP API.")
            else:
                try:
                    cleaned["target_endpoint_url"] = validate_endpoint_url(endpoint_url)
                except EndpointValidationError as exc:
                    self.add_error("target_endpoint_url", str(exc))

        return cleaned