import pytest

from guard.custom_upload import prepare


def test_prepare_replaces_only_registration_and_preserves_scope():
    code = ('from guard.plugin_api import scan_check as register\r\n'
            '@register(name="starter", scope="tenancy")\r\n'
            'def check(ctx):\r\n    return ["starter"]\r\n')
    fixed, errors, scope = prepare("bucket_rule", code)
    assert not errors and scope == "tenancy"
    assert fixed == code.replace('name="starter"', "name='bucket_rule'")
    assert prepare("bucket_rule", fixed) == (fixed, [], scope)


def test_prepare_adds_missing_decorator():
    code = "from guard.plugin_api import scan_check\ndef scan(ctx):\n    return []\n"
    fixed, errors, scope = prepare("bucket_rule", code)
    assert not errors and scope == "regional"
    assert '@scan_check("bucket_rule")\ndef scan(ctx)' in fixed


@pytest.mark.parametrize("deco,signature,reason", [
    ('@scan_check("old", scope="global")', "ctx", "scope"),
    ('@scan_check("old")', "ctx, required", "one positional argument"),
    ('@scan_check("old")\n@scan_check("second")', "ctx", "several checks"),
    ('@scan_check("old", typo=True)', "ctx", "typo"),
])
def test_prepare_explains_framework_mistakes(deco, signature, reason):
    code = f"from guard.plugin_api import scan_check\n{deco}\ndef scan({signature}):\n    return []\n"
    _, errors, _ = prepare("bucket_rule", code)
    assert reason in errors[0] and '@scan_check("bucket_rule"' in errors[0]
