"""DKIM selector record parsing (RFC 6376 subset) and key checks.

Only the fields the drift checks need are interpreted: ``v``, ``k``, ``p``
(key material) and ``t`` (testing flag). RSA key strength is read from
the ASN.1 SubjectPublicKeyInfo
modulus length with a small DER walker; no cryptographic verification of
the key itself is attempted (or needed to spot a 1024-bit key).
"""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass, field

from dmarc_drift.findings import Finding


@dataclass
class DkimRecord:
    selector: str
    raw: str = ""
    present: bool = False
    tags: dict = field(default_factory=dict)
    errors: list = field(default_factory=list)
    key_type: str = ""
    key_bits: int | None = None
    testing: bool = False
    empty_key: bool = False

    def to_dict(self) -> dict:
        return {
            "selector": self.selector,
            "raw": self.raw,
            "present": self.present,
            "tags": dict(self.tags),
            "errors": list(self.errors),
            "key_type": self.key_type,
            "key_bits": self.key_bits,
            "testing": self.testing,
            "empty_key": self.empty_key,
        }


def _der_length(data: bytes, index: int) -> tuple[int, int]:
    first = data[index]
    index += 1
    if first < 0x80:
        return first, index
    count = first & 0x7F
    if count > 4:
        raise ValueError("implausible DER length")
    length = 0
    for offset in range(count):
        length = (length << 8) | data[index + offset]
    return length, index + count


def _der_next(data: bytes, index: int) -> tuple[int, bytes, int]:
    tag = data[index]
    index += 1
    length, index = _der_length(data, index)
    if index + length > len(data):
        raise ValueError("truncated DER")
    return tag, data[index : index + length], index + length


def rsa_key_bits(der: bytes) -> int | None:
    """Bit length of the modulus in a SubjectPublicKeyInfo DER blob."""
    try:
        tag, spki, _ = _der_next(der, 0)
        if tag != 0x30:
            return None
        # The AlgorithmIdentifier must name an RSA key algorithm.
        alg_tag, alg, index = _der_next(spki, 0)
        if alg_tag != 0x30 or not (
            alg.startswith(bytes.fromhex("06092a864886f70d010101"))
            or alg.startswith(bytes.fromhex("06092a864886f70d01010a"))
        ):
            return None
        tag, bit_string, _ = _der_next(spki, index)
        if tag != 0x03 or not bit_string:
            return None
        tag, sequence, _ = _der_next(bit_string, 1)  # skip unused-bits byte
        if tag != 0x30:
            return None
        tag, modulus, _ = _der_next(sequence, 0)
        if tag != 0x02:
            return None
        value = modulus.lstrip(b"\x00")
        if not value:
            return 0
        bits = (len(value) - 1) * 8
        top = value[0]
        while top:
            bits += 1
            top >>= 1
        return bits
    except (IndexError, ValueError, AssertionError):
        return None


def ed25519_key_bits(der: bytes) -> int | None:
    """Raw key length in bits for an Ed25519 SubjectPublicKeyInfo blob."""
    try:
        tag, spki, _ = _der_next(der, 0)
        if tag != 0x30:
            return None
        alg_tag, alg, index = _der_next(spki, 0)
        if alg_tag != 0x30 or alg != bytes.fromhex("06032b6570"):
            return None
        tag, bit_string, _ = _der_next(spki, index)
        if tag != 0x03 or len(bit_string) != 33:  # unused-bits byte + 32 bytes
            return None
        return 256
    except (IndexError, ValueError, AssertionError):
        return None


def parse_dkim_record(selector: str, texts: list) -> DkimRecord:
    """Parse the DKIM TXT record(s) for one selector."""
    record = DkimRecord(selector=selector)
    if texts is None:
        texts = []
    elif isinstance(texts, str):
        texts = [texts]
    elif not isinstance(texts, (list, tuple)):
        texts = [texts]
    if not texts:
        return record
    record.present = True
    if any(not isinstance(t, str) for t in texts):
        record.errors.append("record is not text")
        return record
    # DKIM TXT strings are commonly split across character-strings; the
    # resolver/fixtures already present them joined. Strip stray quotes.
    raw = texts[0].replace('" "', "").strip().strip('"')
    record.raw = raw
    if len(texts) > 1:
        record.errors.append(f"{len(texts)} TXT records at selector (expected one)")

    tags: dict[str, str] = {}
    order: list[str] = []
    for chunk in raw.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        if "=" not in chunk:
            record.errors.append(f"tag without '=': {chunk!r}")
            continue
        name, value = chunk.split("=", 1)
        key = name.strip().lower()
        if not key:
            record.errors.append("tag with empty name")
            continue
        if key in tags:
            record.errors.append(f"duplicate tag {key!r}")
            continue
        tags[key] = value.strip()
        order.append(key)
    record.tags = tags

    record.key_type = tags.get("k", "rsa").lower()
    if "v" in tags:
        if tags.get("v", "").upper() != "DKIM1":
            record.errors.append(f"v tag is not DKIM1: {tags.get('v')!r}")
        elif not order or order[0] != "v":
            record.errors.append("v tag is not the first tag")

    key_b64 = re.sub(r"\s+", "", tags.get("p", ""))
    record.empty_key = "p" in tags and not key_b64
    if "p" not in tags:
        record.errors.append("required tag 'p' (public key) is missing")
    elif key_b64 and not record.empty_key:
        try:
            der = base64.b64decode(key_b64, validate=True)
        except (binascii.Error, ValueError):
            record.errors.append("p tag is not valid base64")
        else:
            if record.key_type == "rsa":
                record.key_bits = rsa_key_bits(der)
                if record.key_bits is None:
                    record.errors.append(
                        "p tag does not contain a parseable RSA public key"
                    )
            elif record.key_type == "ed25519":
                record.key_bits = ed25519_key_bits(der)
                if record.key_bits is None:
                    record.errors.append(
                        "p tag does not contain a parseable Ed25519 public key"
                    )
            else:
                record.errors.append(f"unknown key type k={record.key_type!r}")

    record.testing = "y" in [flag.strip().lower() for flag in tags.get("t", "").split(":")]
    return record


def audit_dkim(domain: str, selector: str, record: DkimRecord, expected: bool) -> list:
    """Findings for one selector. ``expected`` = user supplied this selector."""
    findings: list[Finding] = []
    name = f"{selector}._domainkey.{domain}"
    if not record.present:
        if expected:
            findings.append(
                Finding(
                    domain,
                    "DKIM_SELECTOR_MISSING",
                    "MEDIUM",
                    f"DKIM selector {selector!r} has no TXT record",
                    "Mail signed with this selector cannot be verified: "
                    "receivers find no public key, so DKIM alignment fails "
                    "for that mail.",
                    f"no TXT at {name}",
                    "Publish the DKIM public key at this name, or remove the "
                    "selector from signing configuration if it was retired.",
                )
            )
        return findings

    if record.errors:
        findings.append(
            Finding(
                domain,
                "DKIM_MALFORMED",
                "MEDIUM",
                f"DKIM record for selector {selector!r} is malformed",
                "A malformed DKIM key record cannot be used to verify "
                "signatures, so mail signed with this selector fails DKIM.",
                "; ".join(record.errors) + f" (record at {name})",
                "Fix the p/k/v tags at this name (valid base64 key, DKIM1 version).",
            )
        )
        return findings

    if record.empty_key:
        findings.append(
            Finding(
                domain,
                "DKIM_KEY_REVOKED",
                "INFO",
                f"DKIM selector {selector!r} is revoked (empty p=)",
                "An empty p publishes a revoked key by design; signatures "
                "made with the retired private key no longer verify. This is "
                "correct only if the selector is truly retired.",
                f"empty key at {name}",
                "If the selector was retired accidentally, republish the key; "
                "otherwise this is expected.",
            )
        )
        return findings

    if record.testing:
        findings.append(
            Finding(
                domain,
                "DKIM_TESTING_MODE",
                "MEDIUM",
                f"DKIM selector {selector!r} is in testing mode (t=y)",
                "Receivers treat testing-mode signatures as informational "
                "and do not fail mail on bad signatures, so DKIM provides "
                "no protection while t=y is published.",
                f"t=y at {name}",
                "Remove t=y from the record once signatures verify cleanly.",
            )
        )

    if record.key_type == "rsa" and record.key_bits is not None:
        if record.key_bits < 1024:
            severity = "HIGH"
        elif record.key_bits < 2048:
            severity = "MEDIUM"
        else:
            severity = ""
        if severity:
            findings.append(
                Finding(
                    domain,
                    "DKIM_WEAK_KEY",
                    severity,
                    f"DKIM RSA key for {selector!r} is {record.key_bits} bits",
                    "Short RSA keys are within reach of motivated attackers "
                    "for factoring, letting forged signatures verify as this "
                    "domain.",
                    f"{record.key_bits}-bit RSA key at {name}",
                    "Rotate to a 2048-bit (or 3072-bit) RSA key, or Ed25519.",
                )
            )
    return findings
