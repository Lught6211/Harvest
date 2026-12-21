"""python -m harvest opens the window."""
import multiprocessing

if __name__ == "__main__":
    multiprocessing.freeze_support()  # the .exe starts copies of itself as scan workers; this sends them to work
    from harvest.app import main

    main()
