"""Behavioral and security-boundary tests for surgat.crypto and web/js/ssh_cert.js."""

from __future__ import annotations

import base64
import json
import subprocess
import time
from pathlib import Path

import pytest

from surgat.crypto import (
    CertPolicy,
    CertVerificationError,
    compute_plan_hash,
    derive_apply_challenge,
    derive_check_challenge,
    derive_smoke_challenge,
    format_openssh_ed25519_pubkey,
    generate_ephemeral_ed25519,
    normalize_diff,
    parse_openssh_ed25519_pubkey,
    verify_ssh_cert,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
JS_SSH_CERT_PATH = REPO_ROOT / "web" / "js" / "ssh_cert.js"


def _ssh_keygen_ed25519(path: Path, comment: str = "test@example.com") -> tuple[Path, str]:
    subprocess.run(
        ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", comment, "-f", str(path)],
        check=True,
    )
    pub = path.with_suffix(".pub").read_text(encoding="utf-8").strip()
    return path, pub


def _sign_with_ssh_keygen(
    ca_key: Path,
    user_pub_path: Path,
    *,
    key_id: str = "smoke-test-1",
    principals: str = "infra",
    validity: str = "-60:+900",
    options: list[str] | None = None,
    host_cert: bool = False,
) -> str:
    cmd = [
        "ssh-keygen",
        "-q",
        "-s",
        str(ca_key),
        "-I",
        key_id,
        "-n",
        principals,
        "-V",
        validity,
    ]
    if host_cert:
        cmd.append("-h")
    for opt in options or []:
        cmd.extend(["-O", opt])
    cmd.append(str(user_pub_path))
    subprocess.run(cmd, check=True)
    cert_path = user_pub_path.with_name(f"{user_pub_path.stem}-cert.pub")
    return cert_path.read_text(encoding="utf-8").strip()


def test_ephemeral_keypair_and_pubkey_roundtrip() -> None:
    kp = generate_ephemeral_ed25519()
    assert len(kp.private_key_bytes) == 32
    assert len(kp.public_key_bytes) == 32
    assert kp.public_key_ssh.startswith("ssh-ed25519 ")

    parsed = parse_openssh_ed25519_pubkey(kp.public_key_ssh)
    assert parsed == kp.public_key_bytes

    formatted = format_openssh_ed25519_pubkey(kp.public_key_bytes, comment="ephemeral")
    assert formatted.endswith(" ephemeral")
    assert parse_openssh_ed25519_pubkey(formatted) == kp.public_key_bytes


@pytest.mark.parametrize(
    "bad_pub",
    [
        "",
        "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ==",
        "ssh-ed25519 not-valid-base64!!!",
        "ssh-ed25519 " + base64.b64encode(b"short").decode("ascii"),
    ],
)
def test_parse_openssh_ed25519_pubkey_rejects_malformed(bad_pub: str) -> None:
    with pytest.raises(ValueError):
        parse_openssh_ed25519_pubkey(bad_pub)


def test_derive_smoke_challenge_binds_all_fields() -> None:
    base = derive_smoke_challenge("sess-1", "ssh-ed25519 AAAA", "nonce-1")
    assert len(base) == 32
    assert base == derive_smoke_challenge("sess-1", "ssh-ed25519 AAAA", "nonce-1")
    assert base != derive_smoke_challenge("sess-2", "ssh-ed25519 AAAA", "nonce-1")
    assert base != derive_smoke_challenge("sess-1", "ssh-ed25519 BBBB", "nonce-1")
    assert base != derive_smoke_challenge("sess-1", "ssh-ed25519 AAAA", "nonce-2")


def test_stage_challenges_and_plan_hash_determinism() -> None:
    sha = "a" * 40
    c1 = derive_check_challenge("job1", sha, "site", "ssh-ed25519 AAAA", "n1")
    assert c1 != derive_check_challenge("job1", "b" * 40, "site", "ssh-ed25519 AAAA", "n1")

    diff_a = (
        "\x1b[33mchanged: [host1]\x1b[0m   \r\nPlaybook run took 0 days, 0 hours, 1 minutes\r\n"
    )
    diff_b = "changed: [host1]\nThursday 25 December 2026  12:34:56 +0000 (0:00:01.000)\n"
    assert normalize_diff(diff_a) == normalize_diff(diff_b)
    ph = compute_plan_hash(sha, "site", diff_a)
    assert ph == compute_plan_hash(sha, "site", diff_b)
    assert ph != compute_plan_hash(sha, "other", diff_a)

    c2 = derive_apply_challenge("job1", sha, "site", ph, "ssh-ed25519 BBBB", "n2")
    assert c2 != derive_apply_challenge("job1", sha, "site", "sha256:00", "ssh-ed25519 BBBB", "n2")
    assert c2 != c1


def test_verify_ssh_cert_accepts_valid_openssh_cert(tmp_path: Path) -> None:
    ca_key, ca_pub = _ssh_keygen_ed25519(tmp_path / "ca")
    user_key, user_pub = _ssh_keygen_ed25519(tmp_path / "user")
    cert_line = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["clear", "source-address=100.64.0.10/32"],
    )

    policy = CertPolicy(
        ca_pubkey_ssh=ca_pub,
        principal="infra",
        source_address="100.64.0.10/32",
        max_ttl_seconds=1800,
    )
    verified = verify_ssh_cert(
        cert_line,
        parse_openssh_ed25519_pubkey(user_pub),
        policy,
        now=int(time.time()),
    )
    assert verified.key_id == "smoke-test-1"
    assert verified.principals == ("infra",)
    assert verified.critical_options == {"source-address": "100.64.0.10/32"}
    assert verified.extensions == {}
    assert verified.ca_fingerprint_sha256.startswith("SHA256:")


def test_verify_ssh_cert_rejects_security_violations(tmp_path: Path) -> None:
    ca_key, ca_pub = _ssh_keygen_ed25519(tmp_path / "ca")
    other_ca_key, other_ca_pub = _ssh_keygen_ed25519(tmp_path / "other_ca")
    user_key, user_pub = _ssh_keygen_ed25519(tmp_path / "user")
    other_user_key, other_user_pub = _ssh_keygen_ed25519(tmp_path / "other_user")
    user_pub_bytes = parse_openssh_ed25519_pubkey(user_pub)
    now = int(time.time())

    policy = CertPolicy(
        ca_pubkey_ssh=ca_pub,
        principal="infra",
        source_address="100.64.0.10/32",
        max_ttl_seconds=1800,
        clock_skew_seconds=30,
    )

    # 1. Host certificate rejected
    host_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["clear"],
        host_cert=True,
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(host_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 2. Non-empty extensions rejected (omitting -O clear)
    ext_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["source-address=100.64.0.10/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(ext_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 3. Wrong principal rejected
    bad_principal_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        principals="root",
        options=["clear", "source-address=100.64.0.10/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(bad_principal_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 4. Multiple principals rejected
    multi_principal_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        principals="infra,admin",
        options=["clear", "source-address=100.64.0.10/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(multi_principal_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 5. Missing source-address rejected
    no_src_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["clear"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(no_src_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 6. Wrong source-address rejected
    wrong_src_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["clear", "source-address=100.64.0.99/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(wrong_src_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 7. Valid cert checked against wrong user pubkey or wrong CA pubkey
    valid_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        options=["clear", "source-address=100.64.0.10/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(
            valid_cert,
            parse_openssh_ed25519_pubkey(other_user_pub),
            policy,
            now=now,
        )
    assert exc.value.code

    wrong_ca_policy = CertPolicy(
        ca_pubkey_ssh=other_ca_pub,
        principal="infra",
        source_address="100.64.0.10/32",
        max_ttl_seconds=1800,
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(valid_cert, user_pub_bytes, wrong_ca_policy, now=now)
    assert exc.value.code

    # 8. Expired and not-yet-valid rejected
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(valid_cert, user_pub_bytes, policy, now=now + 3600)
    assert exc.value.code

    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(valid_cert, user_pub_bytes, policy, now=now - 3600)
    assert exc.value.code

    # 9. Excessive TTL rejected
    long_ttl_cert = _sign_with_ssh_keygen(
        ca_key,
        user_key.with_suffix(".pub"),
        validity="-60:+7200",
        options=["clear", "source-address=100.64.0.10/32"],
    )
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(long_ttl_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 10. Tampered signature byte rejected
    parts = valid_cert.split()
    raw = bytearray(base64.b64decode(parts[1]))
    raw[-1] ^= 0x01
    tampered_cert = f"{parts[0]} {base64.b64encode(bytes(raw)).decode('ascii')}"
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(tampered_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 11. Trailing garbage bytes rejected
    trailing_raw = base64.b64decode(parts[1]) + b"\x00"
    trailing_cert = f"{parts[0]} {base64.b64encode(trailing_raw).decode('ascii')}"
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(trailing_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # 12. Multiline cert smuggling rejected
    multiline_cert = f"{valid_cert}\nssh-ed25519 AAAA smuggled"
    with pytest.raises(CertVerificationError) as exc:
        verify_ssh_cert(multiline_cert, user_pub_bytes, policy, now=now)
    assert exc.value.code

    # Keep unused fixture referenced
    assert other_ca_key.exists()
    assert other_user_key.exists()


def test_js_ssh_cert_signer_passes_real_ssh_keygen_and_python_verifier(tmp_path: Path) -> None:
    ca_key, ca_pub = _ssh_keygen_ed25519(tmp_path / "ca")
    kp = generate_ephemeral_ed25519()
    now = int(time.time())
    valid_after = now - 30
    valid_before = now + 900

    payload = json.dumps(
        {
            "caPrivateKeyPem": ca_key.read_text(encoding="utf-8"),
            "userPublicKeySsh": kp.public_key_ssh,
            "keyId": "surgat-js-smoke",
            "principals": ["infra"],
            "validAfter": valid_after,
            "validBefore": valid_before,
            "sourceAddress": "100.64.0.10/32",
            "serial": 42,
        }
    )

    js_uri = json.dumps(JS_SSH_CERT_PATH.as_uri())
    js_script = f"""
import {{
  signOpenSSHEd25519Cert,
  generateEd25519CaKeypair,
}} from {js_uri};
const input = JSON.parse(process.argv[1]);
const signed = await signOpenSSHEd25519Cert(input);
const signedPureJs = await signOpenSSHEd25519Cert({{ ...input, forcePureJs: true }});
const generated = await generateEd25519CaKeypair();
console.log(JSON.stringify({{ signed, signedPureJs, generated }}));
"""
    proc = subprocess.run(
        ["node", "--input-type=module", "-e", js_script, payload],
        capture_output=True,
        text=True,
        check=True,
    )
    out = json.loads(proc.stdout)
    cert_line = out["signed"]["certLine"]
    assert out["signed"]["backend"] in {"webcrypto", "pure-js"}

    cert_file = tmp_path / "js-cert.pub"
    cert_file.write_text(cert_line + "\n", encoding="utf-8")

    inspect_proc = subprocess.run(
        ["ssh-keygen", "-L", "-f", str(cert_file)],
        capture_output=True,
        text=True,
        check=True,
    )
    stdout = inspect_proc.stdout
    assert "Type: ssh-ed25519-cert-v01@openssh.com user certificate" in stdout
    assert 'Key ID: "surgat-js-smoke"' in stdout
    assert "Serial: 42" in stdout
    assert "infra" in stdout
    assert "source-address 100.64.0.10/32" in stdout
    assert "Extensions: (none)" in stdout

    # Cross-verify both default and pure-JS fallback certs with Python verifier
    policy = CertPolicy(
        ca_pubkey_ssh=ca_pub,
        principal="infra",
        source_address="100.64.0.10/32",
        max_ttl_seconds=1800,
    )
    verified = verify_ssh_cert(cert_line, kp.public_key_bytes, policy, now=now)
    assert verified.serial == 42
    assert verified.key_id == "surgat-js-smoke"
    assert verified.principals == ("infra",)
    assert verified.critical_options == {"source-address": "100.64.0.10/32"}
    assert verified.extensions == {}

    assert out["signedPureJs"]["backend"] == "pure-js"
    pure_js_cert = out["signedPureJs"]["certLine"]
    pure_js_file = tmp_path / "js-pure-cert.pub"
    pure_js_file.write_text(pure_js_cert + "\n", encoding="utf-8")
    subprocess.run(["ssh-keygen", "-L", "-f", str(pure_js_file)], check=True, capture_output=True)
    verified_pure = verify_ssh_cert(pure_js_cert, kp.public_key_bytes, policy, now=now)
    assert verified_pure.principals == ("infra",)

    # Verify generateEd25519CaKeypair() yields a real OpenSSH private key accepted by ssh-keygen
    gen_key_path = tmp_path / "js_gen_ca"
    gen_key_path.write_text(out["generated"]["privateKeyPem"], encoding="utf-8")
    gen_key_path.chmod(0o600)
    pub_from_keygen = subprocess.run(
        ["ssh-keygen", "-y", "-f", str(gen_key_path)],
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    assert parse_openssh_ed25519_pubkey(pub_from_keygen) == parse_openssh_ed25519_pubkey(
        out["generated"]["publicKeySsh"]
    )
