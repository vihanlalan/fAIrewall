"""python -m fairewall.lab: run the Lab (respects PORT, as Cloud Run sets it)."""
import argparse
import os

# Only the local-detector settings are read from .env; other keys there (e.g. GEMINI_API_KEY)
# would silently switch the Lab to a paid live model, so they still have to be set explicitly.
_DOTENV_PREFIXES = ("FAIREWALL_LOCAL_DETECTOR", "PROMPT_GUARD_")


def _load_detector_env(path: str = ".env") -> None:
    """Copy PROMPT_GUARD_* and FAIREWALL_LOCAL_DETECTOR from .env; the real environment wins."""
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except OSError:
        return
    for line in lines:
        key, sep, value = line.strip().partition("=")
        key = key.strip()
        if sep and key.startswith(_DOTENV_PREFIXES) and key not in os.environ:
            os.environ[key] = value.strip().strip('"').strip("'")


def main() -> None:
    ap = argparse.ArgumentParser(description="fAIrewall Lab")
    ap.add_argument("--host", default=os.environ.get("HOST", "127.0.0.1"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("PORT", "8080")))
    ap.add_argument("--data", default=None, help="Data directory or postgresql:// URL "
                                                 "(else FAIREWALL_DATABASE_URL or LAB_DATA_DIR)")
    job = ap.add_mutually_exclusive_group()
    job.add_argument("--migrate", action="store_true",
                     help="Create every table and schema, seed the synthetic evidence, then exit (deploy step)")
    job.add_argument("--anchor", action="store_true", help="Seal and publish Lab audit records, then exit")
    args = ap.parse_args()
    _load_detector_env()
    if args.data:
        os.environ["LAB_DATA_DIR" if "://" not in args.data else "FAIREWALL_DATABASE_URL"] = args.data
    if args.anchor:
        from .runtime import run_anchor_from_env
        raise SystemExit(run_anchor_from_env())
    if args.migrate:
        from .runtime import from_env
        lab = from_env()
        print("[fAIrewall Lab] schemas ready; synthetic evidence batches: %d" % len(lab.anchorer.anchors()))
        return
    import uvicorn
    from . import create_app
    app = create_app()
    print("[fAIrewall Lab] http://%s:%d/lab" % ("127.0.0.1" if args.host in ("0.0.0.0", "::") else args.host, args.port))
    uvicorn.run(app, host=args.host, port=args.port, log_level="warning")


if __name__ == "__main__":
    main()
