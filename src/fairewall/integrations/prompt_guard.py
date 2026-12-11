"""Llama Prompt Guard 2 as a local injection detector: no cloud account, no text leaves the host.

The model files are produced by ``tools/export_prompt_guard.py``: an int8 ONNX export of
``meta-llama/Llama-Prompt-Guard-2-86M`` (multilingual, the default) or ``-22M`` (smaller, mainly
English, the fallback where size matters), plus ``tokenizer.json`` and a ``manifest.json`` that
records the source revision, the label map and each file's sha256.

Where the files come from, in order:

* ``PROMPT_GUARD_DIR``: a folder that already holds them (laptops, on-prem).
* ``PROMPT_GUARD_URL``: a base URL serving the three files. They are fetched once per instance
  into a temp folder and checked against ``PROMPT_GUARD_SHA256`` (the manifest's own sha256),
  then against the manifest. Nothing loads unless every hash matches.

Loading is lazy and happens once, under a lock: importing this module, or constructing the
detector, never touches the model. A load or inference failure raises; the firewall's detector
path then fails closed on high-risk calls, as it does for every detector.

Built with Llama. Llama Prompt Guard 2 is licensed under the Llama 4 Community License.
"""

from __future__ import annotations

import hashlib
import json
import os
import tempfile
import threading
import time
import urllib.request
from collections import OrderedDict
from typing import Any, Dict, Optional

from ..detectors import Detector, DetectorResult, OnnxDetector

MODEL_FILE = "model.onnx"
TOKENIZER_FILE = "tokenizer.json"
MANIFEST_FILE = "manifest.json"
FILES = (MODEL_FILE, TOKENIZER_FILE)


class PromptGuardError(RuntimeError):
    """The model could not be fetched, verified or loaded."""


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def verify_dir(folder: str, manifest_sha256: Optional[str] = None) -> Dict[str, Any]:
    """Check the manifest (against a pinned hash, when given) and every file against the manifest."""
    manifest_path = os.path.join(folder, MANIFEST_FILE)
    if not os.path.isfile(manifest_path):
        raise PromptGuardError("no %s in %s" % (MANIFEST_FILE, folder))
    if manifest_sha256 and sha256_file(manifest_path) != manifest_sha256.strip().lower():
        raise PromptGuardError("manifest.json does not match PROMPT_GUARD_SHA256")
    with open(manifest_path, encoding="utf-8") as fh:
        manifest = json.load(fh)
    for name in FILES:
        path = os.path.join(folder, name)
        want = (manifest.get("sha256") or {}).get(name)
        if not want or not os.path.isfile(path) or sha256_file(path) != want:
            raise PromptGuardError("%s is missing or does not match the manifest" % name)
    return manifest


def _fetch(base_url: str, manifest_sha256: str, timeout_s: float = 60.0) -> str:
    """Download the three files into a per-hash temp folder (reused while the instance lives)."""
    if not manifest_sha256:
        raise PromptGuardError("PROMPT_GUARD_URL needs PROMPT_GUARD_SHA256 (the manifest's sha256)")
    folder = os.path.join(tempfile.gettempdir(), "fairewall-prompt-guard-" + manifest_sha256[:16])
    try:
        verify_dir(folder, manifest_sha256)
        return folder  # already fetched and intact on this instance
    except PromptGuardError:
        pass
    os.makedirs(folder, exist_ok=True)
    for name in (MANIFEST_FILE,) + FILES:
        url = base_url.rstrip("/") + "/" + name
        if not url.startswith("https://"):
            raise PromptGuardError("PROMPT_GUARD_URL must be https")
        part = os.path.join(folder, name + ".part")
        with urllib.request.urlopen(url, timeout=timeout_s) as resp, open(part, "wb") as out:  # noqa: S310
            while True:
                chunk = resp.read(1 << 20)
                if not chunk:
                    break
                out.write(chunk)
        os.replace(part, os.path.join(folder, name))
    verify_dir(folder, manifest_sha256)
    return folder


class PromptGuardDetector(Detector):
    """Injection and jailbreak screening with Llama Prompt Guard 2, run locally over ONNX Runtime."""

    name = "prompt_guard"
    deep = False  # local: source sampling never skips it

    def __init__(self, folder: Optional[str] = None, *, url: Optional[str] = None,
                 manifest_sha256: Optional[str] = None, cache_size: int = 2048,
                 onnx: Optional[Detector] = None, manifest: Optional[Dict[str, Any]] = None) -> None:
        if not (folder or url or onnx):
            raise ValueError("PromptGuardDetector needs a folder, a url or a loaded detector")
        self._folder, self._url, self._sha = folder, url, manifest_sha256
        self._onnx = onnx
        self.manifest: Dict[str, Any] = dict(manifest or {})
        self._lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._cache: "OrderedDict[str, DetectorResult]" = OrderedDict()
        self._cache_size = cache_size
        self.load_ms: Optional[float] = None
        self.error: Optional[str] = None

    @classmethod
    def from_env(cls, env: Optional[Dict[str, str]] = None) -> Optional["PromptGuardDetector"]:
        env = dict(os.environ if env is None else env)
        if (env.get("FAIREWALL_LOCAL_DETECTOR") or "").strip().lower() not in ("prompt_guard", "promptguard"):
            return None
        folder = (env.get("PROMPT_GUARD_DIR") or "").strip() or None
        url = (env.get("PROMPT_GUARD_URL") or "").strip() or None
        if not (folder or url):
            raise ValueError("FAIREWALL_LOCAL_DETECTOR=prompt_guard needs PROMPT_GUARD_DIR or PROMPT_GUARD_URL")
        return cls(folder, url=url, manifest_sha256=(env.get("PROMPT_GUARD_SHA256") or "").strip() or None)

    @property
    def loaded(self) -> bool:
        return self._onnx is not None

    def status(self) -> Dict[str, Any]:
        return {"name": self.name, "model": self.manifest.get("model"), "revision": self.manifest.get("revision"),
                "loaded": self.loaded, "load_ms": self.load_ms, "error": self.error}

    def load(self) -> None:
        if self._onnx is not None:
            return
        with self._lock:
            if self._onnx is not None:
                return
            started = time.perf_counter()
            try:
                folder = self._folder or _fetch(self._url or "", self._sha or "")
                manifest = verify_dir(folder, self._sha)
                self._onnx = OnnxDetector(
                    os.path.join(folder, MODEL_FILE), os.path.join(folder, TOKENIZER_FILE),
                    name=self.name, positive_index=int(manifest.get("positive_index", 1)),
                    max_length=int(manifest.get("max_length", 512)))
                self.manifest = manifest
                self.error = None
            except Exception as exc:
                self.error = type(exc).__name__ + ": " + str(exc)[:200]
                raise PromptGuardError(self.error) from exc
            self.load_ms = round((time.perf_counter() - started) * 1000, 1)

    def detect(self, text: str) -> DetectorResult:
        key = hashlib.sha256((text or "").encode("utf-8", "replace")).hexdigest()
        with self._cache_lock:
            hit = self._cache.get(key)
            if hit is not None:
                self._cache.move_to_end(key)
        if hit is not None:
            return DetectorResult(hit.score, hit.label, dict(hit.evidence, cached=True))
        self.load()
        started = time.perf_counter()
        res = self._onnx.detect(text)  # type: ignore[union-attr]
        evidence = dict(res.evidence, model=self.manifest.get("model"), revision=self.manifest.get("revision"),
                        ms=round((time.perf_counter() - started) * 1000, 2))
        out = DetectorResult(res.score, res.label, evidence)
        with self._cache_lock:
            self._cache[key] = out
            while len(self._cache) > self._cache_size:
                self._cache.popitem(last=False)
        return out
