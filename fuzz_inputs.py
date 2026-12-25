"""Coverage-guided, network-free fuzzing of PhishGuard's URL and email inputs."""
import sys
import atheris

with atheris.instrument_imports(include=["app"]):
    import app


# Override providers so arbitrary data is never sent to a live third party.
app.GOOGLE_API_KEY = ""
app.openphish_feed = lambda _: frozenset({"https://bad.example/login"})


def test_one_input(data):
    provider = atheris.FuzzedDataProvider(data)
    sender = provider.ConsumeUnicodeNoSurrogates(256)
    subject = provider.ConsumeUnicodeNoSurrogates(512)
    body = provider.ConsumeUnicodeNoSurrogates(4096)
    result = app.check_email(sender, subject, body)
    assert 0 <= result["score"] <= 100
    assert result["risk"] in {"LOW", "MED", "HIGH"}
    assert isinstance(result["reasons"], list)

    url = data.decode("utf-8", errors="replace")
    result = app.check_url(url)
    assert result["risk"] in {"LOW", "MED", "HIGH"}
    assert isinstance(result["source"], str)


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
