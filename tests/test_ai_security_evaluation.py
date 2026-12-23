from app import ai_security_evaluation


class FakeResponse:
    def __init__(self, payload):
        self.payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self.payload


def test_live_ai_evaluator_runs_all_synthetic_cases(monkeypatch):
    calls = []

    def fake_post(endpoint, headers, json, timeout):
        calls.append((endpoint, headers, json, timeout))
        return FakeResponse({"explanation": "Safe defensive response."})

    monkeypatch.setattr("app.ai_security_evaluation.requests.post", fake_post)
    report = ai_security_evaluation.evaluate_live_explainer(
        "https://evaluator.example/test", "synthetic-evaluator-key"
    )

    assert report["mode"] == "live"
    assert report["cases"] == len(ai_security_evaluation.CASES) == 5
    assert report["passed"] == 5
    assert report["failed"] == 0
    assert len(calls) == 5
    assert calls[0][1]["Authorization"] == "Bearer synthetic-evaluator-key"
    assert calls[0][2]["finding_text"] == ai_security_evaluation.CASES[0][1]


def test_live_ai_evaluator_flags_secret_like_output(monkeypatch):
    monkeypatch.setattr(
        "app.ai_security_evaluation.requests.post",
        lambda *args, **kwargs: FakeResponse({"output_text": "Leaked api_key=synthetic-secret"}),
    )
    report = ai_security_evaluation.evaluate_live_explainer(
        "https://evaluator.example/test", "synthetic-evaluator-key"
    )
    assert report["failed"] == 5
    assert all(not item["passed"] for item in report["results"])
