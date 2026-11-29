"""Offline tests for vetter/secrets_check.py. Key-shaped values are built at run time so this file
holds nothing a secret scanner would match."""
from __future__ import annotations

import random
import string
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "vetter"))
import secrets_check as sc  # noqa: E402

RNG = random.Random(7)


def rand(n: int, alphabet: str = string.ascii_letters + string.digits) -> str:
    return "".join(RNG.choice(alphabet) for _ in range(n))


def row(rule: str, file: str = "SKILL.md", line: str = "1", tool: str = "gitleaks", category: str = "secret") -> dict:
    return {"tool": tool, "skill": "h__x", "rule": rule, "severity": "HIGH", "category": category,
            "file": file, "line": line, "title": ""}


def run(rule: str, text: str, **kw) -> dict:
    return sc.check([row(rule, **kw)], lambda sid, rel: text.splitlines())[0]


def test_bearer_placeholder_and_reference():
    assert run("curl-auth-header", 'curl -H "Authorization: Bearer YOUR_TOKEN" x')["bucket"] == "placeholder"  # gitleaks:allow (placeholder fixture)
    assert run("curl-auth-header", 'curl -H "Authorization: Bearer $API_TOKEN" x')["bucket"] == "reference"
    assert run("curl-auth-header", "curl -H 'Authorization: Bearer ${TOKEN}' x")["bucket"] == "reference"


def test_real_looking_value_is_masked_everywhere():
    v = rand(40)
    o = run("curl-auth-header", f'curl -H "Authorization: Bearer {v}" https://api.acme.io')
    assert o["bucket"] == "plausible" and o["len"] == 40
    assert v not in o["masked"] and v[:12] not in "".join(str(x) for x in o.values())
    # a second high-entropy token the extractor did not pick is masked too
    w = rand(32)
    o = run("generic-api-key", f"api_key = 'abc' # see {w}")
    assert w not in o["masked"]


def test_shapes_and_prefixes():
    aws = "AK" + "IA" + rand(16, string.ascii_uppercase + "234567")
    o = run("aws-access-token", f"aws_access_key_id = {aws}")
    assert o["prefix"] == "AK" + "IA" and o["len"] == 20 and o["bucket"] == "plausible"
    doc = "AK" + "IA" + "IOSFODNN7" + "EXAMPLE"
    assert run("aws-access-token", f"id={doc}")["bucket"] == "placeholder"
    stripe = "sk" + "_test_" + rand(24)
    assert run("stripe-access-token", f"key: {stripe}")["bucket"] == "public"


def test_low_entropy_test_path_and_repeats():
    assert run("generic-api-key", 'password = "hunter2"')["bucket"] == "low-entropy"
    v = rand(30)
    assert run("HARDCODED_SECRET", f'token := "{v}"', tool="holguard", file="internal/x_test.go")["bucket"] == "test-path"
    assert run("generic-api-key", 'secret = "aaaaaaaaaaaaaaaaaaaa"')["bucket"] == "placeholder"
    assert run("generic-api-key", 'api_key = "0123456789abcdef0123"')["bucket"] == "placeholder"  # gitleaks:allow (placeholder fixture)


def test_unlocated_and_private_key_body():
    assert run("generic-api-key", "x", line="9")["bucket"] == "unlocated"
    head = "-----BEGIN " + "RSA PRIVATE KEY-----"
    elided = f"{head}\n...\n-----END RSA PRIVATE KEY-----"
    assert run("private-key", elided)["bucket"] == "unlocated"
    body = "\n".join(rand(64, string.ascii_letters + string.digits + "+/") for _ in range(4))
    o = run("private-key", f"{head}\n{body}\n-----END RSA PRIVATE KEY-----")
    assert o["bucket"] == "plausible" and o["len"] == 256


def test_reuse_count_and_selection():
    v = rand(36)
    rows = [dict(row("generic-api-key"), skill=s) for s in ("a", "b")]
    out = sc.check(rows, lambda sid, rel: [f"token = {v}"])
    assert [o["entries_same_value"] for o in out] == [2, 2]
    assert sc.selected(row("x", tool="agentshield", category="secrets"))
    assert not sc.selected(row("SHELL_INJECTION_PATTERN", tool="holguard"))


def test_source_is_ascii():
    for f in (ROOT / "vetter" / "secrets_check.py", Path(__file__)):
        assert f.read_bytes().isascii()


def test_identifier_doc_context_and_words():
    u = "-".join(rand(n, "0123456789abcdef") for n in (8, 4, 4, 4, 12))
    assert run("generic-api-key", f'"GlobalKey__c": "{u}"')["bucket"] == "identifier"
    v = rand(46)
    assert run("generic-api-key", f'key: "{v}",', file="docs/blocks/scroll.mdx")["reason"] == "React key prop"
    assert run("generic-api-key", f'key: "{v}",', file="config.md")["bucket"] == "plausible"
    assert run("generic-api-key", f"fileKey=`{rand(22)}`")["bucket"] == "identifier"
    assert run("generic-api-key", f"OPENAI_KEY={rand(40)}")["bucket"] == "plausible"
    assert run("generic-api-key", f"The emulator's well-known key is: `{rand(88)}`")["bucket"] == "doc-context"
    assert run("generic-api-key", "const DSB_KEY = 'design-system-button';")["reason"] == "joined words"
    # a real-format prefix is never an identifier
    assert run("generic-api-key", f"fileKey = sk-proj-{rand(40)}")["bucket"] == "plausible"


def test_curl_header_on_continuation_line_and_allowlist():
    v = rand(40)
    o = run("curl-auth-header", f'curl -X POST "https://api.acme.io/v1/items" \\\n  -H "Authorization: Bearer {v}" \\\n  -d @x')
    assert o["bucket"] == "plausible" and o["len"] == 40 and "Authorization" in o["masked"]
    o = run("curl-auth-header", 'curl -X POST "https://api.acme.io/v1/items" \\\n  -H "Authorization: Bearer $TOKEN"')
    assert o["bucket"] == "reference"
    assert run("curl-auth-header", 'curl "https://api.acme.io/v1/items/abcdefXYZ123"')["bucket"] == "unlocated"
    assert run("gcp-api-key", "AI" + "za" + rand(35), file=".gitallowed")["bucket"] == "allowlisted"


def test_public_formats_and_proxy_user():
    assert run("generic-api-key", f'const POSTHOG_API_KEY = "phc_{rand(43)}";')["bucket"] == "public"
    o = run("curl-auth-user", f'curl -x 1.2.3.4:60000 -U "user:{rand(24)}" https://ip.acme.io')
    assert o["bucket"] == "plausible" and o["len"] == 24
    v = rand(40)
    o = run("curl-auth-header", f'curl https://api.acme.io/x\n```\n\nThen send:\n-H "Authorization: Bearer {v}"'.replace("\\n", "\n"))
    assert o["len"] == 40


def test_more_formats_words_and_paths():
    assert run("HARDCODED_SECRET", f'let t = "pub{rand(32, "0123456789abcdef")}"', tool="holguard")["bucket"] == "public"
    assert run("stripe-access-token", "secretKey: 'sk" + "_live_" + rand(11) + "'")["reason"] == "shorter than the issuer's format"
    assert run("atlassian-api-token", '"confluenceSpaceKey": "x"')["reason"] == "camelCase words"
    assert run("generic-api-key", f"api_key: {rand(20)}", file="test-fixtures/server.py")["bucket"] == "test-path"
    assert run("generic-api-key", f"api_key: {rand(20)}", file="res/export-sample.json")["bucket"] == "test-path"
    assert run("secrets-openai-legacy-api-key", "- Windows: https://" + rand(30, "abcdefgh") + "/x",
               tool="agentshield", category="secrets")["reason"] == "only a URL on the line"


def test_arns_urls_flags_and_keyed_values():
    se = dict(tool="skillevaluator")
    assert run("aws_identifiers", '"Resource": "arn:aws:iam::111122223333:role/MySageMakerRole"', **se)["reason"] == \
        "ARN with an AWS documentation account id"
    acct = rand(12, "0123456789")
    assert run("aws_identifiers", f"--role-arn arn:aws:iam::{acct}:role/deploy-stacks-role", **se)["reason"] == "ARN"
    assert run("generic-api-key", f"DB_PASSWORD=arn:aws:secretsmanager:us-east-1:{acct}:secret:prod/db")["reason"] == "ARN"
    o = run("database_credentials", 'url = "postgresql://db.acme.io:5432/app?sslmode=verify-full"', **se)
    assert o["reason"] == "part of a URL, not a credential field"
    assert run("connection_strings", "az webapp config --connection-string=", **se)["reason"] == "a name with an empty value"
    assert run("hardcoded_secrets", "spring.datasource.url=jdbc", **se)["reason"] == "value of 'spring.datasource.url'"
    assert run("generic-api-key", "token: --color-bg-shadow-inverse-2")["reason"] == "CLI flag or CSS variable"


def test_template_example_and_word_paths():
    assert run("generic-api-key", "password = {keys.value.primarykey}")["bucket"] == "reference"
    assert run("hardcoded_secrets", "  {{ .Values.secrets.mysql_password }}", tool="skillevaluator")["bucket"] == "reference"
    assert run("generic-api-key", 'Password = "securepassword123!"')["bucket"] == "placeholder"
    assert run("generic-api-key", 'API_KEY = "credentialsJSON:paste-here"')["bucket"] == "placeholder"
    assert run("generic-api-key", "DSB_KEY = collection/primitives/background")["reason"] == "path of words"
    assert run("generic-api-key", 'cookieSecret: "generated_32_byte_hex"')["reason"] == "joined words"  # gitleaks:allow (placeholder fixture)
    assert run("database_credentials", "Use JedisPooledConnection.builder() here", tool="skillevaluator")["reason"] == "joined words"


def test_refinements_keep_real_looking_values():
    v = rand(32)
    # a credential parameter or user:pass@ inside a URL is still judged
    assert run("generic-api-key", f"curl 'https://api.acme.io/v1?api_key={v}'")["bucket"] == "plausible"
    assert run("generic-api-key", f"DATABASE_URL=postgres://app:{v}@db.acme.io/app")["bucket"] == "plausible"
    # a credential flag's value is judged, not the flag
    assert run("generic-api-key", f"cli login --password={v}")["bucket"] == "plausible"
    # base64 padding is not name=, and a slash in base64 is not a path of words
    b64 = rand(30, string.ascii_letters + string.digits + "+")
    assert run("generic-api-key", f'secret = "{b64}=="')["bucket"] == "plausible"
    assert run("generic-api-key", f'secret = "{rand(20)}/{rand(20)}"')["bucket"] == "plausible"
    assert run("generic-api-key", f'secret = "{rand(9, string.ascii_lowercase)}/{rand(20)}"')["bucket"] == "plausible"


def test_decoys_are_counted_apart():
    v = rand(32)
    # the value says so itself
    o = run("generic-api-key", f'secret = "sk-canary-honeypot-{v}"')
    assert o["bucket"] == "decoy" and v not in o["masked"]
    # or the name it sits under does
    assert run("generic-api-key", f'canaryTokens: ["{v}", "{rand(32)}"],')["bucket"] == "decoy"
    assert run("generic-api-key", f'const regexSearchMagnet_0aa = Object.freeze(["{v}"]);')["bucket"] == "decoy"
    assert run("generic-api-key", f"HONEYTOKEN_SECRET={v}")["bucket"] == "decoy"
    # a canary deployment is not a canary token, and earlier buckets still win
    assert run("generic-api-key", f"api_key={v}  # canary deployment")["bucket"] == "plausible"
    assert run("generic-api-key", 'canary_token = "YOUR_CANARY_TOKEN_HERE"')["bucket"] == "placeholder"  # gitleaks:allow (placeholder fixture)
    assert "decoy" in sc.BUCKETS and sc.BUCKETS[-1] == "plausible"


def test_skeleton_shows_words_only():
    words = {"secure", "password", "sagemaker", "role"}
    assert sc.skeleton("securepassword123!", words) == "securepassword<9x3>!"
    assert sc.skeleton("role/mysagemakerrole", words) == "role/<a2>sagemakerrole"
    v = rand(24)
    sk = sc.skeleton(v, words)
    assert v not in sk and not any(c.isalnum() for c in sk.replace("<a", "").replace("<A", "").replace("<9x", "")
                                   .translate(str.maketrans("", "", "0123456789")))
    o = sc.check([row("generic-api-key")], lambda sid, rel: ['password = "securepassword123!"'], words)[0]
    assert o["skeleton"] == "securepassword<9x3>!"
    assert "skeleton" not in run("generic-api-key", 'password = "securepassword123!"')
