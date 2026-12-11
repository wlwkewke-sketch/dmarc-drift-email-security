"""DKIM selector parsing, DER key-size reading, and audit rules.

Keys are synthetic: the tests build minimal SubjectPublicKeyInfo DER
blobs around a modulus of a chosen byte length, which is exactly the
structure the parser walks. No real key material is copied anywhere.
"""

import base64

import pytest

from dmarc_drift.dkim import audit_dkim, parse_dkim_record, rsa_key_bits


def _tlv(tag, content):
    length = len(content)
    if length < 0x80:
        header = bytes([length])
    else:
        raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
        header = bytes([0x80 | len(raw)]) + raw
    return bytes([tag]) + header + content


def _seq(content):
    return _tlv(0x30, content)


def _rsa_spki(bits):
    modulus = b"\x00" + bytes([0xC0]) + b"\x11" * (bits // 8 - 1)
    exponent = _tlv(0x02, b"\x01\x00\x01")
    rsa_pub = _seq(_tlv(0x02, modulus) + exponent)
    alg = _seq(bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    return _seq(alg + _tlv(0x03, b"\x00" + rsa_pub))


def _ed25519_spki():
    alg = _seq(bytes.fromhex("06032b6570"))
    return _seq(alg + _tlv(0x03, b"\x00" + b"\x07" * 32))


def _b64(der):
    return base64.b64encode(der).decode("ascii")


def _record(bits=2048, extra=""):
    text = f"v=DKIM1; k=rsa; p={_b64(_rsa_spki(bits))}{extra}"
    return parse_dkim_record("sel", [text])


def codes(findings):
    return [finding.code for finding in findings]


@pytest.mark.parametrize("bits", [512, 1024, 2048, 3072])
def test_rsa_key_bits_are_read_from_the_der(bits):
    record = _record(bits)
    assert record.errors == []
    assert record.key_bits == bits
    assert record.key_type == "rsa"


def test_rsa_key_bits_helper_rejects_garbage():
    assert rsa_key_bits(b"") is None
    assert rsa_key_bits(b"\x30\x03\x02\x01\x07") is None
    assert rsa_key_bits(b"\x30\x82\xff\xffgarbage") is None
    assert rsa_key_bits(b"not der at all") is None


def test_audit_strong_key_is_quiet():
    record = _record(2048)
    assert audit_dkim("example.org", "sel", record, expected=True) == []


def test_audit_weak_key_severities():
    medium = audit_dkim("example.org", "sel", _record(1024), expected=True)
    assert codes(medium) == ["DKIM_WEAK_KEY"]
    assert medium[0].severity == "MEDIUM"
    assert "1024 bits" in medium[0].title
    high = audit_dkim("example.org", "sel", _record(512), expected=True)
    assert codes(high) == ["DKIM_WEAK_KEY"]
    assert high[0].severity == "HIGH"


def test_key_with_whitespace_in_p_parses():
    raw = _b64(_rsa_spki(2048))
    spaced = raw[:40] + "\n  " + raw[40:]
    record = parse_dkim_record("sel", [f"v=DKIM1; k=rsa; p={spaced}"])
    assert record.errors == []
    assert record.key_bits == 2048


def test_ed25519_record_is_accepted():
    text = f"v=DKIM1; k=ed25519; p={_b64(_ed25519_spki())}"
    record = parse_dkim_record("sel", [text])
    assert record.errors == []
    assert record.key_bits == 256
    assert audit_dkim("example.org", "sel", record, expected=True) == []


def test_ed25519_key_with_wrong_algorithm_oid_is_malformed():
    # A 32-byte bit string under the RSA algorithm OID is not an Ed25519 key.
    alg = _seq(bytes.fromhex("06092a864886f70d010101") + b"\x05\x00")
    der = _seq(alg + _tlv(0x03, b"\x00" + b"\x07" * 32))
    text = f"v=DKIM1; k=ed25519; p={_b64(der)}"
    record = parse_dkim_record("sel", [text])
    assert record.key_bits is None
    assert record.errors
    assert codes(audit_dkim(
        "example.org", "sel", record, expected=True)) == ["DKIM_MALFORMED"]


def test_ed25519_garbage_key_is_malformed():
    text = f"v=DKIM1; k=ed25519; p={_b64(bytes(44))}"
    record = parse_dkim_record("sel", [text])
    assert record.errors
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_MALFORMED"]


def test_empty_key_is_revoked_info_finding():
    record = parse_dkim_record("sel", ["v=DKIM1; k=rsa; p="])
    assert record.errors == []
    assert record.empty_key
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_KEY_REVOKED"]
    assert findings[0].severity == "INFO"


def test_testing_flag():
    record = _record(2048, "; t=y")
    assert record.testing
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_TESTING_MODE"]
    assert findings[0].severity == "MEDIUM"
    assert _record(2048, "; t=y:s").testing


def test_testing_flag_matching_is_anchored_on_whole_segments():
    record = _record(2048, "; t=ys")
    assert not record.testing
    assert audit_dkim("example.org", "sel", record, expected=True) == []


def test_missing_selector_only_flagged_when_expected():
    record = parse_dkim_record("ghost", [])
    assert not record.present
    expected = audit_dkim("example.org", "ghost", record, expected=True)
    assert codes(expected) == ["DKIM_SELECTOR_MISSING"]
    assert expected[0].severity == "MEDIUM"
    assert audit_dkim("example.org", "ghost", record, expected=False) == []


@pytest.mark.parametrize("text", [
    "v=DKIM1; k=rsa",                                   # missing p
    "v=DKIM1; k=rsa; p=!!!not-base64!!!",              # bad base64
    f"v=DKIM2; k=rsa; p={_b64(_rsa_spki(2048))}",      # wrong version
    "k=rsa; v=DKIM1; p=AAAA",                          # v not first
    "v=DKIM1; k=rsa; k=ed25519; p=AAAA",               # duplicate tag
    "v=DKIM1; garbage; p=AAAA",                        # tag without '='
    "v=DKIM1; =x; p=AAAA",                             # empty tag name
])
def test_malformed_records(text):
    record = parse_dkim_record("sel", [text])
    assert record.errors
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_MALFORMED"]


def test_unknown_key_type_is_malformed():
    text = f"v=DKIM1; k=dsa; p={_b64(_rsa_spki(2048))}"
    record = parse_dkim_record("sel", [text])
    assert any("unknown key type" in e for e in record.errors)


def test_truncated_der_is_malformed_not_silent():
    text = f"v=DKIM1; k=rsa; p={_b64(bytes.fromhex('3003020107'))}"
    record = parse_dkim_record("sel", [text])
    assert record.key_bits is None
    assert any("parseable RSA" in e for e in record.errors)


def test_multiple_txt_records_is_malformed():
    text = f"v=DKIM1; k=rsa; p={_b64(_rsa_spki(2048))}"
    record = parse_dkim_record("sel", [text, text])
    assert record.errors
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_MALFORMED"]


def test_missing_v_tag_is_accepted():
    record = parse_dkim_record(
        "sel", [f"k=rsa; p={_b64(_rsa_spki(2048))}"])
    assert record.errors == []


def test_wrong_typed_texts_do_not_crash():
    record = parse_dkim_record("sel", [123])
    assert record.present
    assert record.errors == ["record is not text"]
    findings = audit_dkim("example.org", "sel", record, expected=True)
    assert codes(findings) == ["DKIM_MALFORMED"]
    empty = parse_dkim_record("sel", None)
    assert not empty.present
    assert empty.errors == []
