"""Public acceptance tests for the image tamper review."""

from __future__ import annotations

import hashlib
import json

import pytest

from imagetrust import (
    STAGES,
    admit,
    admit_image,
    compile_registry,
    parse_reference,
    profile,
    resolve_manifest,
    verify_digest,
    verify_layers,
    verify_signature,
)

LAYERS = [
    {"digest": "sha256:" + "11" * 8, "size": 20},
    {"digest": "sha256:" + "22" * 8, "size": 30},
]
CONFIG = {"digest": "sha256:" + "33" * 8, "size": 10}


def manifest_digest(manifest):
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(body.encode("ascii")).hexdigest()[:32]


def signature(key_id, subject, material):
    return "sig:" + hashlib.sha256((key_id + "|" + subject + "|" + material).encode("ascii")).hexdigest()[:32]


def blobs(**over):
    raw = {
        CONFIG["digest"]: {"size": 10, "diffId": "sha256:" + "44" * 8},
        LAYERS[0]["digest"]: {"size": 20, "diffId": "sha256:" + "55" * 8},
        LAYERS[1]["digest"]: {"size": 30, "diffId": "sha256:" + "66" * 8},
    }
    raw.update(over)
    return raw


def image(**over):
    manifest = over.pop("manifest", {"config": dict(CONFIG), "layers": [dict(layer) for layer in LAYERS]})
    raw = {
        "repository": "app/web",
        "tag": "1.2",
        "digest": manifest_digest(manifest),
        "manifest": manifest,
        "signatures": [{"keyId": "k-01", "subject": manifest_digest(manifest),
                        "value": signature("k-01", manifest_digest(manifest), "material-01")}],
        "diffIds": ["sha256:" + "55" * 8, "sha256:" + "66" * 8],
    }
    raw.update(over)
    return raw


def doc(**over):
    raw = {
        "registry": "reg.example.com",
        "allowedRegistries": ["reg.example.com"],
        "trustedKeys": {"k-01": {"material": "material-01"}},
        "blobs": blobs(),
        "images": [image()],
        "max_layers": 4,
    }
    raw.update(over)
    return raw


def req(**over):
    raw = {
        "reference": "reg.example.com/app/web:1.2@" + image()["digest"],
        "requireSignature": True,
    }
    raw.update(over)
    return raw


def test_profile_and_tampered_manifest_is_refused():
    front = profile()
    assert front["stages"] == list(STAGES) and len(front["stages"]) == 6
    assert front["max_layers"] == 4
    with pytest.raises(ValueError):
        compile_registry(doc(max_layers=5))

    tampered = image()
    tampered["manifest"]["layers"][1]["size"] = 99
    state = admit(doc(images=[tampered]), req(reference="reg.example.com/app/web:1.2"), 100)
    assert state["state"] == "skipped" and state["reason"] == "digest"
    assert state["stages"] == list(STAGES[:3])


def test_pinned_digest_must_match_the_tag():
    state = admit(doc(), req(reference="reg.example.com/app/web:1.2@sha256:" + "99" * 16), 100)
    assert state["state"] == "skipped" and state["reason"] == "digest_ref"
    assert state["stages"] == list(STAGES[:2])


def test_signature_requires_a_trusted_key():
    rogue = image(signatures=[{"keyId": "k-99", "subject": image()["digest"],
                               "value": signature("k-99", image()["digest"], "")}])
    state = admit(doc(images=[rogue]), req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "signature"
    assert state["stages"] == list(STAGES[:4])


def test_every_layer_blob_is_checked():
    partial = blobs()
    del partial[LAYERS[1]["digest"]]
    state = admit(doc(blobs=partial), req(), 100)
    assert state["state"] == "skipped" and state["reason"] == "blob"
    assert state["stages"] == list(STAGES[:5])

    ok = admit(doc(), req(), 100)
    assert ok["state"] == "admitted" and ok["stages"] == list(STAGES)
    assert ok["handle"].startswith("image_") and ok["stamp"] == 100


def test_admit_requires_the_layer_stage():
    resolved = resolve_manifest(parse_reference(compile_registry(doc()), req()), req())
    signed = verify_signature(verify_digest(resolved, req()), req())
    assert signed["state"] == "signed"
    blocked = admit_image(signed, 100)
    assert blocked["state"] == "signed" and "handle" not in blocked

    layered = verify_layers(signed, req())
    done = admit_image(layered, 100)
    assert done["state"] == "admitted" and done["handle"] == "image_" + done["digest"]
