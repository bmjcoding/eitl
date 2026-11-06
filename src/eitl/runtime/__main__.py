from .process import main

if __name__ == "__main__":
    try:
        main()
    except Exception:
        raise SystemExit("deployment unavailable") from None
