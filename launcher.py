"""PyInstaller entry point."""

import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()
    from rakshak.__main__ import main

    main()
