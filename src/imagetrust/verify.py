"""Container image admission over six ordered stages.

The reference is parsed, the tag resolved, the manifest digest recomputed, the
signature checked against the resolved digest and a trusted key, the layer
blobs and diff identifiers verified, and only then is the image admitted.
"""

from __future__ import annotations

import hashlib
import json
import re

ERROR = "invalid image request"
STAGES = ("reference", "manifest", "digest", "signature", "layers", "admit")
MAX_IMAGES = 8
MAX_LAYERS = 4
DIGEST = re.compile(r"^sha256:[0-9a-f]{8,64}$")
KEYID = re.compile(r"^k-[0-9]{2}$")
DNS = re.compile(r"^[a-z0-9]([-a-z0-9.]*[a-z0-9])?$")
REPO = re.compile(r"^[a-z0-9][a-z0-9._/-]*[a-z0-9]$")
TAG = re.compile(r"^[a-z0-9][a-z0-9._-]{0,31}$")
REFERENCE = re.compile(
    r"^(?P<registry>[a-z0-9]([-a-z0-9.]*[a-z0-9])?)/(?P<repository>[a-z0-9][a-z0-9._/-]*[a-z0-9])"
    r":(?P<tag>[a-z0-9][a-z0-9._-]{0,31})(@(?P<digest>sha256:[0-9a-f]{8,64}))?$"
)

def _fail():
    raise ValueError(ERROR)


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        _fail()
    if not low <= len(value) <= limit:
        _fail()
    return value


def _int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        _fail()
    if not low <= value <= high:
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _exact(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _skip(stage, reason):
    return {
        "state": "skipped",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
    }

def _digest_of(manifest):
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode("ascii")).hexdigest()[:32]


def profile():
    """Report the stage order and the numeric bounds of the admission."""
    return {
        "stages": list(STAGES),
        "max_images": MAX_IMAGES,
        "max_layers": MAX_LAYERS,
    }


def _blob(raw):
    body = _exact(raw, ("size", "diffId"))
    size = _int(body["size"], 1, 10 ** 7)
    diff = _text(body["diffId"], 71)
    if DIGEST.match(diff) is None:
        _fail()
    return {"size": size, "diffId": diff}


def compile_registry(document):
    """Validate the registry policy, the keys, the blobs and the images."""
    raw = _exact(document, ("registry", "allowedRegistries", "trustedKeys", "blobs", "images", "max_layers"))
    registry = _text(raw["registry"], 63)
    if DNS.match(registry) is None:
        _fail()
    allowed = []
    for item in _items(raw["allowedRegistries"], 1, 3):
        if not isinstance(item, str) or DNS.match(item) is None or item in allowed:
            _fail()
        allowed.append(item)
    if registry not in allowed:
        _fail()
    max_layers = _int(raw["max_layers"], 1, MAX_LAYERS)
    keys = {}
    if not isinstance(raw["trustedKeys"], dict) or len(raw["trustedKeys"]) > 4:
        _fail()
    for key_id, value in raw["trustedKeys"].items():
        if not isinstance(key_id, str) or KEYID.match(key_id) is None:
            _fail()
        body = _exact(value, ("material",))
        keys[key_id] = {"material": _text(body["material"], 32, 8)}
    blobs = {}
    if not isinstance(raw["blobs"], dict) or len(raw["blobs"]) > 16:
        _fail()
    for digest, value in raw["blobs"].items():
        if not isinstance(digest, str) or DIGEST.match(digest) is None:
            _fail()
        blobs[digest] = _blob(value)
    images = []
    for item in _items(raw["images"], 1, MAX_IMAGES):
        entry = _exact(item, ("repository", "tag", "digest", "manifest", "signatures", "diffIds"))
        repository = _text(entry["repository"], 96)
        tag = _text(entry["tag"], 32)
        if REPO.match(repository) is None or TAG.match(tag) is None:
            _fail()
        digest = _text(entry["digest"], 71)
        if DIGEST.match(digest) is None:
            _fail()
        if any(seen["repository"] == repository and seen["tag"] == tag for seen in images):
            _fail()
        manifest = _exact(entry["manifest"], ("config", "layers"))
        config = _exact(manifest["config"], ("digest", "size"))
        config_digest = _text(config["digest"], 71)
        if DIGEST.match(config_digest) is None:
            _fail()
        config_size = _int(config["size"], 1, 10 ** 7)
        layers = []
        for layer in _items(manifest["layers"], 1, max_layers):
            body = _exact(layer, ("digest", "size"))
            layer_digest = _text(body["digest"], 71)
            if DIGEST.match(layer_digest) is None:
                _fail()
            layers.append({"digest": layer_digest, "size": _int(body["size"], 1, 10 ** 7)})
        signatures = []
        for signature in _items(entry["signatures"], 0, 3):
            body = _exact(signature, ("keyId", "subject", "value"))
            key_id = _text(body["keyId"], 8)
            if KEYID.match(key_id) is None:
                _fail()
            subject = _text(body["subject"], 71)
            if DIGEST.match(subject) is None:
                _fail()
            value = _text(body["value"], 64)
            if not value.startswith("sig:"):
                _fail()
            signatures.append({"keyId": key_id, "subject": subject, "value": value})
        diff_ids = []
        for item in _items(entry["diffIds"], 0, max_layers):
            diff = _text(item, 71)
            if DIGEST.match(diff) is None:
                _fail()
            diff_ids.append(diff)
        images.append(
            {
                "repository": repository,
                "tag": tag,
                "digest": digest,
                "manifest": {"config": {"digest": config_digest, "size": config_size}, "layers": layers},
                "signatures": signatures,
                "diffIds": diff_ids,
            }
        )
    return {
        "state": "configured",
        "stage": "reference",
        "stages": list(STAGES[:1]),
        "allowed": False,
        "registry": registry,
        "allowedRegistries": allowed,
        "trustedKeys": keys,
        "blobs": blobs,
        "images": images,
        "max_layers": max_layers,
    }


def _request(raw):
    body = _exact(raw, ("reference", "requireSignature"))
    reference = _text(body["reference"], 160)
    if REFERENCE.match(reference) is None:
        _fail()
    if not isinstance(body["requireSignature"], bool):
        _fail()
    return {"reference": reference, "requireSignature": body["requireSignature"]}


def parse_reference(configured, request):
    """Parse the reference and refuse a registry outside the allowlist."""
    if configured.get("state") != "configured":
        return configured
    body = _request(request)
    match = REFERENCE.match(body["reference"])
    registry = match.group("registry")
    if registry not in configured["allowedRegistries"]:
        return _skip("reference", "registry")
    state = dict(configured)
    state.update(
        {
            "state": "parsed",
            "stage": "reference",
            "stages": list(STAGES[:2]),
            "registry_name": registry,
            "repository": match.group("repository"),
            "tag": match.group("tag"),
            "digest_ref": match.group("digest") or "",
            "requireSignature": body["requireSignature"],
            "request": body,
        }
    )
    return state


def resolve_manifest(parsed, request):
    """Resolve the tag and keep a pinned digest consistent with the record."""
    if parsed.get("state") != "parsed":
        return parsed
    body = _request(request)
    chosen = None
    for image in parsed["images"]:
        if image["repository"] == parsed["repository"] and image["tag"] == parsed["tag"]:
            chosen = image
            break
    if chosen is None:
        return _skip("manifest", "unknown")
    if parsed["digest_ref"] and chosen["digest"] != parsed["digest_ref"]:
        return _skip("manifest", "digest_ref")
    state = dict(parsed)
    state.update(
        {
            "state": "resolved",
            "stage": "manifest",
            "stages": list(STAGES[:3]),
            "image": chosen,
        }
    )
    return state


def verify_digest(resolved, request):
    """Recompute the manifest digest and compare it with the record."""
    if resolved.get("state") != "resolved":
        return resolved
    _request(request)
    image = resolved["image"]
    computed = _digest_of(image["manifest"])
    if computed != image["digest"]:
        return _skip("digest", "digest")
    state = dict(resolved)
    state.update(
        {
            "state": "verified",
            "stage": "digest",
            "stages": list(STAGES[:4]),
            "computed": computed,
        }
    )
    return state


def _signature_value(key_id, subject, material):
    return "sig:" + hashlib.sha256(
        (key_id + "|" + subject + "|" + material).encode("ascii")
    ).hexdigest()[:32]


def verify_signature(verified, request):
    """Require a signature over the resolved digest from a trusted key."""
    if verified.get("state") != "verified":
        return verified
    _request(request)
    image = verified["image"]
    signer = ""
    for signature in image["signatures"]:
        key = verified["trustedKeys"].get(signature["keyId"])
        if key is None:
            continue
        if signature["subject"] != verified["computed"]:
            continue
        if signature["value"] != _signature_value(signature["keyId"], signature["subject"], key["material"]):
            continue
        signer = signature["keyId"]
        break
    if verified["requireSignature"] and not signer:
        return _skip("signature", "signature")
    state = dict(verified)
    state.update(
        {
            "state": "signed",
            "stage": "signature",
            "stages": list(STAGES[:5]),
            "signer": signer,
        }
    )
    return state


def verify_layers(signed, request):
    """Check every blob, the config digest, the sizes and the diff identifiers."""
    if signed.get("state") != "signed":
        return signed
    _request(request)
    image = signed["image"]
    manifest = image["manifest"]
    config = manifest["config"]
    config_blob = signed["blobs"].get(config["digest"])
    if config_blob is None:
        return _skip("layers", "config")
    if config_blob["size"] != config["size"]:
        return _skip("layers", "size")
    if len(manifest["layers"]) != len(image["diffIds"]):
        return _skip("layers", "diffids")
    root = []
    for index, layer in enumerate(manifest["layers"]):
        blob = signed["blobs"].get(layer["digest"])
        if blob is None:
            return _skip("layers", "blob")
        if blob["size"] != layer["size"]:
            return _skip("layers", "size")
        if blob["diffId"] != image["diffIds"][index]:
            return _skip("layers", "diffids")
        root.append(layer["digest"])
    state = dict(signed)
    state.update(
        {
            "state": "layered",
            "stage": "layers",
            "stages": list(STAGES[:5]),
            "root": hashlib.sha256("|".join(root).encode("ascii")).hexdigest()[:16],
        }
    )
    return state


def admit_image(layered, now):
    """Admit only a fully layered image and bind the record to a digest."""
    if layered.get("state") != "layered":
        return layered
    stamp = _int(now, 0, 10 ** 9)
    image = layered["image"]
    material = "|".join(
        [
            layered["registry_name"],
            image["repository"],
            image["tag"],
            image["digest"],
            layered["signer"],
            layered["root"],
        ]
    )
    digest = hashlib.sha256(material.encode("ascii")).hexdigest()[:24]
    state = dict(layered)
    state.update(
        {
            "state": "admitted",
            "stage": "admit",
            "stages": list(STAGES),
            "allowed": True,
            "digest": digest,
            "handle": "image_" + digest,
            "stamp": stamp,
        }
    )
    return state


def admit(document, request, now):
    """Drive reference, manifest, digest, signature, layers and admit."""
    try:
        configured = compile_registry(document)
    except (ValueError, TypeError, KeyError):
        return _rejected("reference", "malformed_registry")
    try:
        parsed = parse_reference(configured, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("reference", "malformed_reference")
    if parsed["state"] != "parsed":
        return parsed
    try:
        resolved = resolve_manifest(parsed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("manifest", "malformed_manifest")
    if resolved["state"] != "resolved":
        return resolved
    try:
        verified = verify_digest(resolved, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("digest", "malformed_digest")
    if verified["state"] != "verified":
        return verified
    try:
        signed = verify_signature(verified, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("signature", "malformed_signature")
    if signed["state"] != "signed":
        return signed
    try:
        layered = verify_layers(signed, request)
    except (ValueError, TypeError, KeyError):
        return _rejected("layers", "malformed_layers")
    if layered["state"] != "layered":
        return layered
    try:
        return admit_image(layered, now)
    except (ValueError, TypeError):
        return _rejected("admit", "malformed_admit")
